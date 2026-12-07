import os
from django.core.files import File
from django.core.management.base import BaseCommand
from django.conf import settings
from images.models import Image

SAMPLES = [
    ("Forest Canopy", "forest_canopy.jpg",
     "Sunlight filtering through a dense green forest canopy.", 12.99),
    ("Mountain Lake", "mountain_lake.jpg",
     "Still blue lake surrounded by mountains at dawn.", 14.99),
    ("Sunset Field", "sunset_field.jpg",
     "Golden sunset light over an open field.", 9.99),
    ("Office Meeting", "office_meeting.jpg",
     "Professionals collaborating in a modern office.", 19.99),
    ("Handshake Deal", "handshake_deal.jpg",
     "Close-up of a business handshake sealing a deal.", 17.99),
    ("City Skyline", "city_skyline.jpg",
     "Downtown skyline at dusk with city lights.", 22.99),
    ("Circuit Board", "circuit_board.jpg",
     "Macro shot of an electronic circuit board.", 15.99),
    ("Server Room", "server_room.jpg",
     "Rows of server racks in a data center.", 24.99),
    ("Code Screen", "code_screen.jpg",
     "Lines of source code displayed on a monitor.", 11.99),
]


class Command(BaseCommand):
    help = "Seeds sample Images so the catalog can be browsed and purchased."

    def handle(self, *args, **options):
        base = os.path.join(settings.BASE_DIR, "seed_data")
        if not os.path.isdir(base):
            self.stderr.write(self.style.ERROR(
                f"seed_data folder not found at {base}. "
                "Copy the seed_data folder into your project root (next to manage.py)."
            ))
            return

        for title, filename, desc, price in SAMPLES:
            if Image.objects.filter(title=title).exists():
                self.stdout.write(f"Skipped (already exists): {title}")
                continue
            path = os.path.join(base, filename)
            if not os.path.exists(path):
                self.stderr.write(self.style.WARNING(f"Missing file, skipped: {filename}"))
                continue
            with open(path, "rb") as f:
                img = Image(
                    title=title,
                    description=desc,
                    price=price,
                    is_active=True,
                )
                img.image_file.save(filename, File(f), save=True)
            self.stdout.write(self.style.SUCCESS(f"Image created: {title}"))

        self.stdout.write(self.style.SUCCESS("Seeding complete."))
