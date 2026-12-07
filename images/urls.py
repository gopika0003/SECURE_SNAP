from django.urls import path
from . import views

urlpatterns = [
    path('',                       views.image_list,     name='image_list'),
    path('<int:pk>/',              views.image_detail,   name='image_detail'),
    path('<int:pk>/preview/',      views.preview_image,  name='image_preview'),
    path('import/<int:pexels_id>/',views.import_and_view,name='import_pexels'),
]
