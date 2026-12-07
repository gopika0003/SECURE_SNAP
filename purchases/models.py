from django.db import models
from django.contrib.auth.models import User
from images.models import Image


class Purchase(models.Model):
    user         = models.ForeignKey(User, on_delete=models.CASCADE)
    image        = models.ForeignKey(Image, on_delete=models.CASCADE)
    purchased_at = models.DateTimeField(auto_now_add=True)
    is_verified  = models.BooleanField(default=False)

    class Meta:
        unique_together = ('user', 'image')

    def __str__(self):
        return f"{self.user.username} - {self.image.title}"


class CartItem(models.Model):
    user     = models.ForeignKey(User, on_delete=models.CASCADE)
    image    = models.ForeignKey(Image, on_delete=models.CASCADE)
    added_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        unique_together = ('user', 'image')

    def __str__(self):
        return f"{self.user.username} - {self.image.title} (cart)"
