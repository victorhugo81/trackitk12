"""
Tests for: due dates and overdue reminders, CSV exports, the check-out
station and end-of-year collection.
"""
import csv
import io
from datetime import date, datetime, timedelta, timezone

import pytest

from tests.conftest import _uid


def _today():
    return date.today()


def _device(db_objs, model_cls, device_id):
    return db_objs.get(model_cls, device_id)


@pytest.fixture()
def checked_out(db_objs):
    """Factory: a device checked out to a new patron, optionally with a due date."""
    def make(due_date=None, **kw):
        patron_id = db_objs.patron()
        device_id = db_objs.device(assigned_to_id=patron_id, due_date=due_date, **kw)
        return device_id, patron_id
    return make


def _csv_rows(response):
    text = response.data.decode('utf-8-sig')
    return list(csv.DictReader(io.StringIO(text)))


# ---------------------------------------------------------------------------
# Due dates and overdue
# ---------------------------------------------------------------------------

class TestDueDates:
    def test_overdue_filter_lists_only_overdue_devices(self, admin_client, db_objs, checked_out):
        from application.models import Device
        late, _ = checked_out(due_date=_today() - timedelta(days=1))
        on_time, _ = checked_out(due_date=_today() + timedelta(days=5))
        late_serial = db_objs.get(Device, late).serial_num
        on_time_serial = db_objs.get(Device, on_time).serial_num
        rv = admin_client.get('/devices?availability_filter=overdue&per_page=50')
        assert late_serial.encode() in rv.data
        assert on_time_serial.encode() not in rv.data

    def test_returned_device_is_not_overdue(self, admin_client, db_objs, checked_out):
        from application.models import Device
        device_id, _ = checked_out(due_date=_today() - timedelta(days=3))
        admin_client.post(f'/checkin_device/{device_id}')
        serial = db_objs.get(Device, device_id).serial_num
        assert serial.encode() not in admin_client.get('/devices?availability_filter=overdue&per_page=50').data

    def test_dashboard_shows_overdue_alert(self, admin_client, checked_out):
        checked_out(due_date=_today() - timedelta(days=1))
        assert b'past their due date' in admin_client.get('/').data or \
               b'past its due date' in admin_client.get('/').data

    def test_assign_sets_due_date_and_logs_it(self, app, admin_client, db_objs):
        from application.models import Device, DeviceHistory
        device_id, patron_id = db_objs.device(), db_objs.patron()
        due = _today() + timedelta(days=30)
        admin_client.post(f'/assign_device/{patron_id}', data={'device_id': device_id, 'due_date': due.isoformat()})
        assert db_objs.get(Device, device_id).due_date == due
        with app.app_context():
            fields = {h.field_name for h in DeviceHistory.query.filter_by(device_id=device_id)}
        assert 'Due Date' in fields

    def test_check_in_keeps_patron_in_history(self, admin_client, db_objs, checked_out):
        from application.models import Device
        device_id, patron_id = checked_out()
        admin_client.post(f'/checkin_device/{device_id}')
        device = db_objs.get(Device, device_id)
        assert device.return_at is not None and device.assigned_to_id == patron_id


class FakeMailConnection:
    sent = []

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def send(self, message):
        self.sent.append(message)


class TestOverdueReminders:
    def test_emails_each_overdue_patron_once(self, app, admin_client, db_objs, checked_out, monkeypatch):
        from main import db
        from application.models import Patron
        FakeMailConnection.sent = []
        monkeypatch.setattr('application.routes.mail.connect', lambda: FakeMailConnection())
        # Earlier tests may have left overdue devices behind: count only this test's patron.
        first, patron_id = checked_out(due_date=_today() - timedelta(days=2))
        db_objs.device(assigned_to_id=patron_id, due_date=_today() - timedelta(days=1))
        with app.app_context():
            email = db.session.get(Patron, patron_id).email
        rv = admin_client.post('/devices/overdue/remind', follow_redirects=True)
        assert rv.status_code == 200
        assert b'overdue reminder email(s)' in rv.data
        to_patron = [m for m in FakeMailConnection.sent if m.recipients == [email]]
        assert len(to_patron) == 1
        assert to_patron[0].body.count('\n  - ') == 2  # one line per overdue device

    def test_staff_cannot_send_reminders(self, staff_client):
        assert staff_client.post('/devices/overdue/remind').status_code == 403


# ---------------------------------------------------------------------------
# CSV exports
# ---------------------------------------------------------------------------

class TestExports:
    def test_device_export_uses_page_filters(self, admin_client, db_objs, checked_out):
        from application.models import Device
        late, _ = checked_out(due_date=_today() - timedelta(days=1))
        db_objs.device()  # available, so not in a "checked out" export
        rv = admin_client.get('/devices/export?availability_filter=checked_out')
        assert rv.status_code == 200
        assert rv.mimetype == 'text/csv'
        assert 'attachment' in rv.headers['Content-Disposition']
        rows = _csv_rows(rv)
        assert rows and all(r['Status'] == 'Checked Out' for r in rows)
        late_row = next(r for r in rows if r['Serial Number'] == db_objs.get(Device, late).serial_num)
        assert late_row['Overdue'] == 'Yes'

    def test_export_neutralises_spreadsheet_formulas(self, admin_client, db_objs):
        db_objs.device(device_tag='=HYPERLINK("http://x")')
        rows = _csv_rows(admin_client.get('/devices/export'))
        tags = [r['Device Tag'] for r in rows if 'HYPERLINK' in r['Device Tag']]
        assert tags and all(t.startswith("'=") for t in tags)

    def test_patron_export(self, admin_client, db_objs, checked_out):
        from application.models import Device, Patron
        device_id, patron_id = checked_out()
        badge = db_objs.get(Patron, patron_id).badge_id
        rows = _csv_rows(admin_client.get(f'/patrons/export?search={badge}'))
        assert len(rows) == 1
        assert rows[0]['Devices Checked Out'] == db_objs.get(Device, device_id).serial_num

    def test_patron_export_needs_admin_or_tech(self, staff_client):
        assert staff_client.get('/patrons/export').status_code == 403


# ---------------------------------------------------------------------------
# Check-out station
# ---------------------------------------------------------------------------

class TestCheckoutStation:
    def _scan(self, client, badge, code, due=''):
        return client.post('/checkout-station', data={'badge_id': badge, 'device_code': code, 'due_date': due},
                           follow_redirects=True)

    def test_page_loads(self, admin_client):
        assert admin_client.get('/checkout-station').status_code == 200

    def test_scan_checks_device_out(self, admin_client, db_objs):
        from application.models import Device, Patron
        patron_id, device_id = db_objs.patron(), db_objs.device(device_tag=f'TAG-{_uid()}')
        badge = db_objs.get(Patron, patron_id).badge_id
        tag = db_objs.get(Device, device_id).device_tag
        due = _today() + timedelta(days=10)
        rv = self._scan(admin_client, badge, tag, due.isoformat())
        assert b'Checked out' in rv.data
        device = db_objs.get(Device, device_id)
        assert device.assigned_to_id == patron_id and device.return_at is None and device.due_date == due
        # The due date stays filled in for the next scan.
        assert due.isoformat().encode() in admin_client.get('/checkout-station').data

    def test_device_out_to_someone_else_is_refused(self, admin_client, db_objs, checked_out):
        from application.models import Device, Patron
        device_id, owner = checked_out()
        other = db_objs.patron()
        rv = self._scan(admin_client, db_objs.get(Patron, other).badge_id, db_objs.get(Device, device_id).serial_num)
        assert b'is still checked out to' in rv.data
        assert db_objs.get(Device, device_id).assigned_to_id == owner

    def test_unknown_badge_and_device_in_repair(self, admin_client, db_objs):
        from application.models import Device, Patron
        device_id = db_objs.device(in_repair=True)
        serial = db_objs.get(Device, device_id).serial_num
        assert b'No patron with badge' in self._scan(admin_client, 'NO-SUCH-BADGE', serial).data
        badge = db_objs.get(Patron, db_objs.patron()).badge_id
        assert b'In Repair' in self._scan(admin_client, badge, serial).data

    def test_staff_cannot_use_station(self, staff_client):
        assert staff_client.get('/checkout-station').status_code == 403


# ---------------------------------------------------------------------------
# End-of-year collection
# ---------------------------------------------------------------------------

class TestCollection:
    def test_scan_collects_device_and_progress_updates(self, admin_client, db_objs, checked_out):
        from application.models import Device, Site
        site_id = db_objs.site()
        collected_id, _ = checked_out(site=site_id)
        checked_out(site=site_id)  # still out
        serial = db_objs.get(Device, collected_id).serial_num

        rv = admin_client.post('/collection/scan', data={'device_code': serial, 'site_filter': site_id},
                               follow_redirects=True)
        assert b'Collected' in rv.data
        assert db_objs.get(Device, collected_id).return_at is not None
        assert b'1 of 2 collected' in rv.data

        again = admin_client.post('/collection/scan', data={'device_code': serial, 'site_filter': site_id},
                                  follow_redirects=True)
        assert b'already checked in' in again.data

    def test_unknown_device(self, admin_client):
        rv = admin_client.post('/collection/scan', data={'device_code': 'NOPE-123'}, follow_redirects=True)
        assert b'No device with serial number or tag' in rv.data

    def test_grade_order(self):
        from application.routes import _grade_sort_key
        assert sorted(['10', '2', 'KN', '1', 'Adult'], key=_grade_sort_key) == ['KN', '1', '2', '10', 'Adult']

    def test_staff_cannot_use_collection(self, staff_client):
        assert staff_client.get('/collection').status_code == 403
