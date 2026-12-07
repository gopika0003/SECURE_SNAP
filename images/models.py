from django.db import models


class Image(models.Model):
    title       = models.CharField(max_length=200)
    description = models.TextField(blank=True)
    image_file  = models.ImageField(upload_to='images/')
    price       = models.DecimalField(max_digits=8, decimal_places=2)
    uploaded_at = models.DateTimeField(auto_now_add=True)
    is_active   = models.BooleanField(default=True)
    pexels_id   = models.CharField(max_length=50, blank=True, null=True, unique=True)

    def __str__(self):
        return self.title
