import logging
import os

from django.shortcuts import render, get_object_or_404, redirect
from django.contrib import messages
from django.http import FileResponse, Http404
from django.db.models import Sum
from images.models import Image
from .models import Purchase, CartItem
from accounts.decorators import customer_only, login_required_message
from accounts.models import UserActivity
from accounts.throttle import client_ip

security_log = logging.getLogger('securesnap.security')


@customer_only
@login_required_message("Please log in or create an account to add images to your cart.")
def add_to_cart(request, pk):
    image = get_object_or_404(Image, pk=pk, is_active=True)
    if Purchase.objects.filter(user=request.user, image=image).exists():
        messages.info(request, 'You already own this image.')
        return redirect('image_detail', pk=pk)
    CartItem.objects.get_or_create(user=request.user, image=image)
    messages.success(request, f'"{image.title}" added to cart.')
    return redirect('cart_view')


@customer_only
@login_required_message("Please log in to continue.")
def remove_from_cart(request, pk):
    CartItem.objects.filter(user=request.user, image__pk=pk).delete()
    return redirect('cart_view')


@customer_only
@login_required_message("Please log in or create an account to view your cart.")
def cart_view(request):
    items = CartItem.objects.filter(user=request.user).select_related('image')
    total = items.aggregate(total=Sum('image__price'))['total'] or 0
    return render(request, 'purchases/cart.html', {'items': items, 'total': total})


@customer_only
@login_required_message("Please log in or create an account to check out.")
def checkout(request):
    items = CartItem.objects.filter(user=request.user).select_related('image')
    if not items.exists():
        messages.info(request, 'Your cart is empty.')
        return redirect('cart_view')
    total = items.aggregate(total=Sum('image__price'))['total'] or 0
    if request.method == 'POST':
        count = items.count()
        for item in items:
            Purchase.objects.get_or_create(
                user=request.user, image=item.image,
                defaults={'is_verified': True},
            )
        items.delete()
        UserActivity.log(request, 'purchase',
                         detail=f'{count} image(s), total {total}')
        return redirect('payment_success')
    return render(request, 'purchases/checkout.html', {
        'items': items, 'total': total, 'upi_id': 'demo@upi',
    })


@customer_only
@login_required_message("Please log in to continue.")
def payment_success(request):
    return render(request, 'purchases/payment_success.html')


@customer_only
@login_required_message("Please log in or create an account to download your image.")
def download_image(request, pk):
    # Ownership is enforced by the query itself: a user with no verified
    # Purchase for this image gets a 404, so image IDs cannot be enumerated to
    # obtain files that were never bought.
    try:
        purchase = Purchase.objects.get(user=request.user, image__pk=pk, is_verified=True)
    except Purchase.DoesNotExist:
        security_log.warning(
            'DOWNLOAD_DENIED user=%s image=%s ip=%s reason=not_purchased',
            request.user.username, pk, client_ip(request),
        )
        UserActivity.log(request, 'download_denied', detail=f'image #{pk}, not purchased')
        raise Http404('Not found.')

    path = purchase.image.image_file.path
    if not os.path.exists(path):
        raise Http404('File not found.')

    security_log.info(
        'DOWNLOAD_OK user=%s image=%s ip=%s',
        request.user.username, pk, client_ip(request),
    )
    UserActivity.log(request, 'download', detail=purchase.image.title)
    filename = os.path.basename(purchase.image.image_file.name)
    response = FileResponse(open(path, 'rb'), as_attachment=True)
    response['Content-Disposition'] = f'attachment; filename="{filename}"'
    return response


@customer_only
@login_required_message("Please log in or create an account to view your purchase history.")
def my_purchases(request):
    purchases = Purchase.objects.filter(user=request.user).select_related('image').order_by('-purchased_at')
    return render(request, 'purchases/my_purchases.html', {'purchases': purchases})
