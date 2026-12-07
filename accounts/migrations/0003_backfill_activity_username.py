from django.db import migrations


def backfill_usernames(apps, schema_editor):
    """Snapshot the username onto activity rows recorded before the field existed."""
    UserActivity = apps.get_model('accounts', 'UserActivity')
    for activity in UserActivity.objects.filter(username='').select_related('user'):
        if activity.user_id:
            activity.username = activity.user.username
            activity.save(update_fields=['username'])


class Migration(migrations.Migration):

    dependencies = [
        ('accounts', '0002_alter_useractivity_options_useractivity_detail_and_more'),
    ]

    operations = [
        migrations.RunPython(backfill_usernames, migrations.RunPython.noop),
    ]
