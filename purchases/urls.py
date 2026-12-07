from django.urls import path
from . import views

urlpatterns = [
    path('cart/',                  views.cart_view,        name='cart_view'),
    path('cart/add/<int:pk>/',     views.add_to_cart,      name='add_to_cart'),
    path('cart/remove/<int:pk>/',  views.remove_from_cart, name='remove_from_cart'),
    path('checkout/',              views.checkout,         name='checkout'),
    path('payment-success/',       views.payment_success,  name='payment_success'),
    path('download/<int:pk>/',     views.download_image,   name='download_image'),
    path('my-purchases/',          views.my_purchases,     name='my_purchases'),
]
