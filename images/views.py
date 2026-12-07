import io
import logging
import random

import requests
from PIL import Image as PILImage, ImageDraw
from django.conf import settings
from django.core.files.base import ContentFile
from django.http import FileResponse, Http404, HttpResponse
from django.shortcuts import render, get_object_or_404, redirect

from accounts.decorators import customer_only, login_required_message
from .models import Image
from purchases.models import Purchase

security_log = logging.getLogger('securesnap.security')

PREVIEW_MAX_WIDTH = 900

PEXELS_SEARCH_URL = "https://api.pexels.com/v1/search"
DEFAULT_PRICE_RANGE = (9.99, 49.99)
DEFAULT_KEYWORDS = [
    'nature', 'travel', 'business', 'technology', 'animals',
    'food', 'city', 'ocean', 'mountains', 'architecture'
]


def _price_for(pexels_id):
    return round(random.Random(str(pexels_id)).uniform(*DEFAULT_PRICE_RANGE), 2)


def _pexels_search(query, per_page=20):
    key = getattr(settings, 'PEXELS_API_KEY', '')
    if not key:
        return []
    try:
        r = requests.get(
            PEXELS_SEARCH_URL,
            headers={"Authorization": key},
            params={"query": query, "per_page": per_page, "orientation": "landscape"},
            timeout=10,
        )
        r.raise_for_status()
        return r.json().get("photos", [])
    except Exception:
        return []


@customer_only
def image_list(request):
    query = request.GET.get('q', '').strip()
    pexels_results = []

    if query:
        pexels_results = _pexels_search(query, per_page=20)
    else:
        random.shuffle(DEFAULT_KEYWORDS)
        all_results = []
        for keyword in DEFAULT_KEYWORDS[:5]:
         all_results += _pexels_search(keyword, per_page=4)
        random.shuffle(all_results)
        pexels_results = all_results

    for photo in pexels_results:
        photo['price'] = _price_for(photo['id'])

    return render(request, 'images/list.html', {
        'images': [],
        'pexels_results': pexels_results,
        'query': query,
    })


@customer_only
@login_required_message("Please log in or create an account to view and purchase this image.")
def import_and_view(request, pexels_id):
    existing = Image.objects.filter(pexels_id=str(pexels_id)).first()
    if existing:
        return redirect('image_detail', pk=existing.pk)

    key = getattr(settings, 'PEXELS_API_KEY', '')
    try:
        r = requests.get(
            f"https://api.pexels.com/v1/photos/{pexels_id}",
            headers={"Authorization": key},
            timeout=10,
        )
        r.raise_for_status()
        photo = r.json()
    except Exception:
        return redirect('image_list')

    try:
        img_resp = requests.get(photo['src']['large'], timeout=20)
        img_resp.raise_for_status()
        file_content = ContentFile(img_resp.content)
    except Exception:
        return redirect('image_list')

    title        = photo.get('alt') or f"Photo {pexels_id}"
    photographer = photo.get('photographer', '')
    description  = f"Photo by {photographer} on Pexels." if photographer else ""
    price        = _price_for(pexels_id)

    img_obj = Image(
        title=title[:200],
        description=description,
        price=price,
        is_active=True,
        pexels_id=str(pexels_id),
    )
    img_obj.image_file.save(f"pexels_{pexels_id}.jpg", file_content, save=True)
    return redirect('image_detail', pk=img_obj.pk)


@customer_only
@login_required_message("Please log in or create an account to preview this image.")
def preview_image(request, pk):
    """Serve a watermarked, downscaled preview.

    Originals live outside any publicly served directory, so this is the only
    way to see an image before buying it. Buyers get the clean original from
    purchases.views.download_image instead.
    """
    image = get_object_or_404(Image, pk=pk, is_active=True)

    if Purchase.objects.filter(user=request.user, image=image, is_verified=True).exists():
        # Owner: no watermark needed, but still served through this view rather
        # than from a public URL.
        try:
            return FileResponse(image.image_file.open('rb'), content_type='image/jpeg')
        except FileNotFoundError:
            raise Http404('Image file not found.')

    try:
        with image.image_file.open('rb') as fh:
            original = PILImage.open(fh)
            original.load()
    except (FileNotFoundError, OSError):
        raise Http404('Image file not found.')

    preview = original.convert('RGB')
    if preview.width > PREVIEW_MAX_WIDTH:
        ratio = PREVIEW_MAX_WIDTH / preview.width
        preview = preview.resize(
            (PREVIEW_MAX_WIDTH, int(preview.height * ratio)),
            PILImage.LANCZOS,
        )

    draw = ImageDraw.Draw(preview, 'RGBA')
    step_x, step_y = 260, 150
    for x in range(0, preview.width + step_x, step_x):
        for y in range(0, preview.height + step_y, step_y):
            draw.text((x, y), 'SecureSnap  PREVIEW', fill=(255, 255, 255, 110))

    buffer = io.BytesIO()
    preview.save(buffer, format='JPEG', quality=70)
    response = HttpResponse(buffer.getvalue(), content_type='image/jpeg')
    response['Cache-Control'] = 'private, max-age=300'
    return response


@customer_only
@login_required_message("Please log in or create an account to view and purchase this image.")
def image_detail(request, pk):
    image = get_object_or_404(Image, pk=pk, is_active=True)
    already_purchased = Purchase.objects.filter(user=request.user, image=image).exists()
    return render(request, 'images/detail.html', {
        'image': image,
        'already_purchased': already_purchased,
    })