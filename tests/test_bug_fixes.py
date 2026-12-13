"""
Regression tests for bugs that used to crash pages or silently misbehave:

  - non-numeric filter values in the URL (dashboard, devices page)
  - Edit Device: blank check-out date, duplicate serial number, old condition values
  - Return Device on a device that isn't assigned to anyone
  - deleting a category / site / role / user that is still in use
  - bulk device import accepting different conditions than the device form
  - Edit User: password change when the notification email fails, unlocking a locked user
  - FTP import (button) and the scheduled FTP import in scheduled_jobs.py
"""
import ftplib
import io
import uuid
from datetime import date, datetime, timedelta, timezone

import pytest
from werkzeug.security import check_password_hash, generate_password_hash

from tests.conftest import ADMIN_EMAIL, USER_EMAIL


def _uid():
    return uuid.uuid4().hex[:8]


@pytest.fixture()
def db_objs(app):
    """Factory for test records; each returns the new record's id."""
    from main import db
    from application.models import Category, Device, Patron, Role, Site, User
    from application.utils import hash_email

    def admin_id():
        key = app.config['ENCRYPTION_KEY']
        return User.query.filter_by(email_hash=hash_email(ADMIN_EMAIL, key)).first().id

    def site_id():
        return Site.query.filter_by(site_name='Test School').first().id

    class Factory:
        def category(self):
            with app.app_context():
                c = Category(category_name=f'Cat {_uid()}')
                db.session.add(c)
                db.session.commit()
                return c.id

        def site(self):
            with app.app_context():
                u = _uid()
                s = Site(site_name=f'Site {u}', site_acronyms=u, site_cds=f'cds-{u}',
                         site_code=f'code-{u}', site_address='1 Main St', site_type='High School')
                db.session.add(s)
                db.session.commit()
                return s.id

        def role(self):
            """A deletable role: roles 1-5 are protected, so make sure the id is above 5."""
            with app.app_context():
                while True:
                    r = Role(role_name=f'Role {_uid()}')
                    db.session.add(r)
                    db.session.commit()
                    if r.id > 5:
                        return r.id

        def user(self, role_id=None, site=None, **kw):
            with app.app_context():
                u = User(first_name='Test', last_name=_uid(), email=f'{_uid()}@example.com',
                         status='Active', password_hash=generate_password_hash('x'),
                         role_id=role_id or Role.query.filter_by(role_name='Staff').first().id,
                         site_id=site or site_id(), **kw)
                db.session.add(u)
                db.session.commit()
                return u.id

        def patron(self, role_id=None, site=None):
            with app.app_context():
                p = Patron(badge_id=_uid(), first_name='Pat', last_name='Ron',
                           email=f'{_uid()}@example.com', grade='5', status='Active', rm_num='1',
                           role_id=role_id or Role.query.filter_by(role_name='Staff').first().id,
                           site_id=site or site_id())
                db.session.add(p)
                db.session.commit()
                return p.id

        def device(self, category=None, site=None, user=None, **kw):
            with app.app_context():
                d = Device(category_id=category or self.category(), serial_num=f'SN-{_uid()}',
                           brand_name='Dell', model_name='Latitude',
                           device_condition=kw.pop('device_condition', 'new'),
                           site_id=site or site_id(), user_id=user or admin_id(), **kw)
                db.session.add(d)
                db.session.commit()
                return d.id

        def get(self, model, pk):
            with app.app_context():
                obj = db.session.get(model, pk)
                if obj is not None:
                    db.session.expunge(obj)
                return obj

    return Factory()


def _device_form(app, device_id, **overrides):
    """The POST data Edit Device would send for this device, with overrides."""
    from main import db
    from application.models import Device
    with app.app_context():
        d = db.session.get(Device, device_id)
        data = dict(category_id=d.category_id, serial_num=d.serial_num, device_tag='',
                    brand_name=d.brand_name, model_name=d.model_name,
                    device_condition=d.device_condition, site_id=d.site_id,
                    assigned_to_id=0, chkout_at='', return_at='', expiration_date='', comments='')
    data.update(overrides)
    return data


# ---------------------------------------------------------------------------
# Non-numeric filters in the URL
# ---------------------------------------------------------------------------

class TestBadFilterValues:
    def test_dashboard_ignores_non_numeric_filters(self, admin_client):
        rv = admin_client.get('/?site_filter=abc&category_filter=x&role_filter=1;drop')
        assert rv.status_code == 200

    def test_devices_page_ignores_non_numeric_filters(self, admin_client):
        rv = admin_client.get('/devices?site_filter=abc&category_filter=x')
        assert rv.status_code == 200

    def test_numeric_filters_still_apply(self, admin_client, db_objs):
        from application.models import Device
        site_a, site_b = db_objs.site(), db_objs.site()
        serial = db_objs.get(Device, db_objs.device(site=site_a)).serial_num
        assert serial.encode() in admin_client.get(f'/devices?site_filter={site_a}').data
        assert serial.encode() not in admin_client.get(f'/devices?site_filter={site_b}').data


# ---------------------------------------------------------------------------
# Edit Device
# ---------------------------------------------------------------------------

class TestEditDevice:
    def test_blank_checkout_date_keeps_current_date(self, app, admin_client, db_objs):
        from application.models import Device
        device_id = db_objs.device()
        before = db_objs.get(Device, device_id).chkout_at
        rv = admin_client.post(f'/edit_device/{device_id}', data=_device_form(app, device_id, chkout_at=''))
        assert rv.status_code == 302
        assert db_objs.get(Device, device_id).chkout_at == before

    def test_duplicate_serial_shows_message(self, app, admin_client, db_objs):
        from application.models import Device
        first = db_objs.device()
        second = db_objs.device()
        taken = db_objs.get(Device, first).serial_num
        original = db_objs.get(Device, second).serial_num
        rv = admin_client.post(f'/edit_device/{second}', data=_device_form(app, second, serial_num=taken))
        assert rv.status_code == 200
        assert b'Another device already has this serial number' in rv.data
        assert db_objs.get(Device, second).serial_num == original

    def test_device_with_old_condition_value_can_be_saved(self, app, admin_client, db_objs):
        from application.models import Device
        device_id = db_objs.device(device_condition='good')  # value from the old import list
        rv = admin_client.post(f'/edit_device/{device_id}',
                               data=_device_form(app, device_id, model_name='Renamed'))
        assert rv.status_code == 302
        saved = db_objs.get(Device, device_id)
        assert saved.model_name == 'Renamed'
        assert saved.device_condition == 'good'


# ---------------------------------------------------------------------------
# Return Device
# ---------------------------------------------------------------------------

class TestReturnDevice:
    def test_unassigned_device_redirects_with_message(self, admin_client, db_objs):
        device_id = db_objs.device()
        rv = admin_client.post(f'/return_device/{device_id}')
        assert rv.status_code == 302
        assert rv.headers['Location'].endswith('/devices')

    def test_assigned_device_gets_return_date(self, admin_client, db_objs):
        from application.models import Device
        patron_id = db_objs.patron()
        device_id = db_objs.device(assigned_to_id=patron_id)
        rv = admin_client.post(f'/return_device/{device_id}')
        assert rv.status_code == 302
        assert rv.headers['Location'].endswith(f'/patron_details/{patron_id}')
        assert db_objs.get(Device, device_id).return_at is not None


# ---------------------------------------------------------------------------
# Deleting records that are still in use
# ---------------------------------------------------------------------------

class TestDeleteInUse:
    def test_category_with_devices_is_kept(self, admin_client, db_objs):
        from application.models import Category
        category_id = db_objs.category()
        db_objs.device(category=category_id)
        rv = admin_client.post(f'/delete_category/{category_id}', follow_redirects=True)
        assert rv.status_code == 200
        assert b"can&#39;t be deleted" in rv.data
        assert db_objs.get(Category, category_id) is not None

    def test_unused_category_is_deleted(self, admin_client, db_objs):
        from application.models import Category
        category_id = db_objs.category()
        rv = admin_client.post(f'/delete_category/{category_id}')
        assert rv.status_code == 302
        assert db_objs.get(Category, category_id) is None

    def test_site_with_users_and_devices_is_kept(self, admin_client, db_objs):
        from application.models import Site
        site_id = db_objs.site()
        db_objs.user(site=site_id)
        db_objs.device(site=site_id)
        rv = admin_client.post(f'/delete_site/{site_id}', follow_redirects=True)
        assert rv.status_code == 200
        assert b'1 user, 1 device' in rv.data
        assert db_objs.get(Site, site_id) is not None

    def test_unused_site_is_deleted(self, admin_client, db_objs):
        from application.models import Site
        site_id = db_objs.site()
        assert admin_client.post(f'/delete_site/{site_id}').status_code == 302
        assert db_objs.get(Site, site_id) is None

    def test_role_with_users_is_kept(self, admin_client, db_objs):
        from application.models import Role
        role_id = db_objs.role()
        db_objs.user(role_id=role_id)
        rv = admin_client.post(f'/delete_role/{role_id}', follow_redirects=True)
        assert rv.status_code == 200
        assert b"can&#39;t be deleted" in rv.data
        assert db_objs.get(Role, role_id) is not None

    def test_unused_role_is_deleted(self, admin_client, db_objs):
        from application.models import Role
        role_id = db_objs.role()
        assert admin_client.post(f'/delete_role/{role_id}').status_code == 302
        assert db_objs.get(Role, role_id) is None

    def test_user_who_created_devices_is_kept(self, admin_client, db_objs):
        from application.models import User
        user_id = db_objs.user()
        db_objs.device(user=user_id)
        rv = admin_client.post(f'/delete_user/{user_id}', follow_redirects=True)
        assert rv.status_code == 200
        assert b'Set their status to Inactive instead' in rv.data
        assert db_objs.get(User, user_id) is not None

    def test_user_with_upload_history_is_deleted_and_log_kept(self, app, admin_client, db_objs):
        from main import db
        from application.models import BulkUploadLog, User
        user_id = db_objs.user()
        with app.app_context():
            log = BulkUploadLog(filename='x.csv', uploaded_by_id=user_id)
            db.session.add(log)
            db.session.commit()
            log_id = log.id
        assert admin_client.post(f'/delete_user/{user_id}').status_code == 302
        assert db_objs.get(User, user_id) is None
        kept = db_objs.get(BulkUploadLog, log_id)
        assert kept is not None and kept.uploaded_by_id is None


# ---------------------------------------------------------------------------
# Bulk device import conditions
# ---------------------------------------------------------------------------

class TestBulkDeviceConditions:
    def _upload(self, app, client, condition):
        from main import db
        from application.models import Category, Device
        with app.app_context():
            if not Category.query.filter_by(category_name='Laptop').first():
                db.session.add(Category(category_name='Laptop'))
                db.session.commit()
        serial = f'SN-{_uid()}'
        csv = ('category_name,serial_num,brand_name,model_name,device_condition,site_name\n'
               f'Laptop,{serial},Dell,Latitude,{condition},Test School\n')
        rv = client.post('/bulk_upload_devices',
                         data={'csvFile': (io.BytesIO(csv.encode()), 'devices.csv')},
                         content_type='multipart/form-data')
        assert rv.status_code == 200
        with app.app_context():
            return Device.query.filter_by(serial_num=serial).first() is not None

    @pytest.mark.parametrize('condition', ['new', 'used', 'damaged', 'refurbished'])
    def test_form_conditions_are_accepted(self, app, admin_client, condition):
        assert self._upload(app, admin_client, condition)

    def test_condition_not_in_form_is_rejected(self, app, admin_client):
        assert not self._upload(app, admin_client, 'broken_screen')

    def test_import_and_form_use_the_same_list(self):
        from application.forms import DEVICE_CONDITIONS, DeviceForm
        assert DeviceForm.device_condition.kwargs['choices'] is DEVICE_CONDITIONS


# ---------------------------------------------------------------------------
# Edit User
# ---------------------------------------------------------------------------

def _user_form(app, user_id, **overrides):
    from main import db
    from application.models import User
    with app.app_context():
        u = db.session.get(User, user_id)
        data = dict(first_name=u.first_name, middle_name='', last_name=u.last_name, email=u.email,
                    role_id=u.role_id, site_id=u.site_id, rm_num='', status=u.status, password='')
    data.update(overrides)
    return data


class TestEditUser:
    def test_password_saved_even_if_notification_email_fails(self, app, admin_client, db_objs, monkeypatch):
        from application.models import User

        def fail(user):
            raise ConnectionRefusedError('no SMTP server')
        monkeypatch.setattr('application.routes.send_password_updated_email', fail)

        user_id = db_objs.user()
        new_password = 'NewPassword1!x'
        rv = admin_client.post(f'/edit_user/{user_id}',
                               data=_user_form(app, user_id, password=new_password),
                               follow_redirects=True)
        assert rv.status_code == 200
        assert b'notification email could not be sent' in rv.data
        assert check_password_hash(db_objs.get(User, user_id).password_hash, new_password)

    def test_saving_locked_active_user_unlocks_them(self, app, admin_client, db_objs):
        from application.models import User
        user_id = db_objs.user(failed_attempts=5)
        rv = admin_client.post(f'/edit_user/{user_id}', data=_user_form(app, user_id))
        assert rv.status_code == 302
        assert db_objs.get(User, user_id).failed_attempts == 0


# ---------------------------------------------------------------------------
# FTP import: the button and the schedule
# ---------------------------------------------------------------------------

class FakeFTP:
    """Stands in for ftplib.FTP, serving files from FakeFTP.files."""
    files = {}

    def connect(self, host, port, timeout=None):
        pass

    def login(self, user, password):
        pass

    def retrbinary(self, cmd, callback):
        path = cmd.split(' ', 1)[1]
        if path not in self.files:
            raise ftplib.error_perm('550 file not found')
        callback(self.files[path])

    def quit(self):
        pass


def _users_csv(app):
    """users.csv listing the two seeded accounts, so the import keeps them Active."""
    from application.models import Role
    with app.app_context():
        admin_role = Role.query.filter_by(role_name='Admin').first().id
        staff_role = Role.query.filter_by(role_name='Staff').first().id
    return ('first_name,last_name,email,role_id,site_name,rm_num\n'
            f'Admin,User,{ADMIN_EMAIL},{admin_role},Test School,1\n'
            f'Staff,User,{USER_EMAIL},{staff_role},Test School,2\n').encode()


class TestFtpImport:
    def test_import_button_uses_shared_import(self, app, admin_client, monkeypatch):
        from application.models import BulkUploadLog
        FakeFTP.files = {'/data/users.csv': _users_csv(app)}
        monkeypatch.setattr(ftplib, 'FTP', FakeFTP)
        rv = admin_client.post('/ftp-upload-users', data=dict(
            ftp_host='ftp.example.com', ftp_port='21', ftp_username='u',
            ftp_password='p', ftp_path='/data'), follow_redirects=True)
        assert rv.status_code == 200
        assert b'FTP import successful: 0 users added, 2 updated.' in rv.data
        with app.app_context():
            log = BulkUploadLog.query.order_by(BulkUploadLog.id.desc()).first()
            assert log.filename == '[FTP] users.csv' and log.status == 'success'


@pytest.fixture()
def ftp_org(app):
    """Organization with saved FTP credentials and the schedule enabled; restored afterwards."""
    from main import db
    from application.models import Organization
    from application.utils import encrypt_mail_password
    key = app.config['ENCRYPTION_KEY']
    with app.app_context():
        org = db.session.get(Organization, 1)
        org.ftp_host_enc = encrypt_mail_password('ftp.example.com', key)
        org.ftp_username_enc = encrypt_mail_password('u', key)
        org.ftp_password_enc = encrypt_mail_password('p', key)
        org.ftp_path = '/data/users.csv'  # old format: file instead of folder
        org.ftp_schedule_enabled = True
        org.ftp_schedule_start_date = None
        org.ftp_schedule_stop_date = None
        org.ftp_last_run_at = None
        org.ftp_last_run_status = None
        db.session.commit()
    yield
    with app.app_context():
        org = db.session.get(Organization, 1)
        org.ftp_schedule_enabled = False
        org.ftp_host_enc = org.ftp_username_enc = org.ftp_password_enc = org.ftp_path = None
        db.session.commit()


class TestScheduledFtpImport:
    def _org(self, app):
        from main import db
        from application.models import Organization
        with app.app_context():
            org = db.session.get(Organization, 1)
            db.session.expunge(org)
            return org

    def test_module_exists(self):
        from application.scheduled_jobs import run_org_ftp_schedule
        assert callable(run_org_ftp_schedule)

    def test_runs_the_import_and_records_success(self, app, ftp_org, monkeypatch):
        from application.models import BulkUploadLog
        from application.scheduled_jobs import run_org_ftp_schedule
        FakeFTP.files = {'/data/users.csv': _users_csv(app)}
        monkeypatch.setattr(ftplib, 'FTP', FakeFTP)
        run_org_ftp_schedule()
        org = self._org(app)
        assert org.ftp_last_run_status == 'success'
        assert org.ftp_last_run_at is not None
        with app.app_context():
            log = BulkUploadLog.query.order_by(BulkUploadLog.id.desc()).first()
            assert log.filename == '[FTP Scheduled] users.csv'
            assert log.uploaded_by_id is None and log.users_updated == 2

    def test_failure_is_recorded(self, app, ftp_org, monkeypatch):
        from application.models import BulkUploadLog
        from application.scheduled_jobs import run_org_ftp_schedule
        FakeFTP.files = {}  # users.csv missing on the server
        monkeypatch.setattr(ftplib, 'FTP', FakeFTP)
        run_org_ftp_schedule()
        assert self._org(app).ftp_last_run_status == 'error'
        with app.app_context():
            log = BulkUploadLog.query.order_by(BulkUploadLog.id.desc()).first()
            assert log.filename == '[FTP Scheduled] users.csv' and log.status == 'error'

    def test_skipped_before_start_date(self, app, ftp_org, monkeypatch):
        from main import db
        from application.models import Organization
        from application.scheduled_jobs import run_org_ftp_schedule
        with app.app_context():
            db.session.get(Organization, 1).ftp_schedule_start_date = (
                datetime.now(timezone.utc).date() + timedelta(days=1))
            db.session.commit()
        calls = []
        monkeypatch.setattr('application.routes._ftp_import', lambda *a, **k: calls.append(a))
        run_org_ftp_schedule()
        assert calls == []
        assert self._org(app).ftp_last_run_status is None
