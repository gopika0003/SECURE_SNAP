from django.db import migrations, models


class Migration(migrations.Migration):

    dependencies = [
        ('images', '0001_initial'),
    ]

    operations = [
        migrations.AddField(
            model_name='image',
            name='pexels_id',
            field=models.CharField(blank=True, max_length=50, null=True, unique=True),
        ),
    ]
