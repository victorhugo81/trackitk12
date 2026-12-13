"""
Tests for the guard rails added around risky behavior:

  - user imports (CSV and FTP) never deactivate admins or the person importing
  - FTP-created users must change their password and default to Active
  - failed-login lockouts expire after LOCKOUT_MINUTES
  - non-admins only see their own site's devices, patrons and dashboard
"""
import ftplib
import io
from datetime import datetime, timedelta, timezone

import pytest
from werkzeug.security import generate_password_hash

from tests.conftest import ADMIN_EMAIL, USER_EMAIL, _uid
from tests.test_bug_fixes import FakeFTP, _users_csv


def _role_id(app, name):
    from main import db
    from application.models import Role
    with app.app_context():
        role = Role.query.filter_by(role_name=name).first()
        if role is None:
            role = Role(role_name=name)
            db.session.add(role)
            db.session.commit()
        return role.id


def _user(app, user_id):
    from main import db
    from application.models import User
    with app.app_context():
        u = db.session.get(User, user_id)
        db.session.expunge(u)
        return u


# ---------------------------------------------------------------------------
# User imports never deactivate admins or the importer
# ---------------------------------------------------------------------------

class TestImportDeactivation:
    def test_csv_upload_keeps_admins_and_uploader_active(self, app, admin_client, db_objs):
        other_admin = db_objs.user(role_id=_role_id(app, 'Admin'))
        missing_staff = db_objs.user()
        # The file lists only the seeded staff account: not the uploader, not the other admin.
        staff_role = _role_id(app, 'Staff')
        csv = ('first_name,last_name,email,role_id,site_name,rm_num\n'
               f'Staff,User,{USER_EMAIL},{staff_role},Test School,2\n')
        rv = admin_client.post('/bulk-upload-users',
                               data={'csvFile': (io.BytesIO(csv.encode()), 'users.csv')},
                               content_type='multipart/form-data')
        assert rv.status_code == 302
        assert _user(app, other_admin).status == 'Active'
        assert _user(app, missing_staff).status == 'Inactive'
        from application.models import User
        from application.utils import hash_email
        with app.app_context():
            me = User.query.filter_by(email_hash=hash_email(ADMIN_EMAIL, app.config['ENCRYPTION_KEY'])).first()
            assert me.status == 'Active'

    def test_ftp_import_keeps_admins_active(self, app, admin_client, db_objs, monkeypatch):
        other_admin = db_objs.user(role_id=_role_id(app, 'Admin'))
        missing_staff = db_objs.user()
        FakeFTP.files = {'/data/users.csv': _users_csv(app)}
        monkeypatch.setattr(ftplib, 'FTP', FakeFTP)
        admin_client.post('/ftp-upload-users', data=dict(
            ftp_host='ftp.example.com', ftp_port='21', ftp_username='u',
            ftp_password='p', ftp_path='/data'))
        assert _user(app, other_admin).status == 'Active'
        assert _user(app, missing_staff).status == 'Inactive'


class TestFtpNewUsers:
    def test_new_users_must_change_password_and_default_to_active(self, app, admin_client, monkeypatch):
        from application.models import User
        from application.utils import hash_email
        email = f'{_uid()}@example.com'
        staff_role = _role_id(app, 'Staff')
        FakeFTP.files = {'/data/users.csv': _users_csv(app) + (
            f'New,Person,{email},{staff_role},Test School,3\n').encode()}
        # The status column exists but is blank for the new row.
        FakeFTP.files['/data/users.csv'] = FakeFTP.files['/data/users.csv'].replace(
            b'first_name,last_name,email,role_id,site_name,rm_num\n',
            b'first_name,last_name,email,role_id,site_name,rm_num,status\n')
        monkeypatch.setattr(ftplib, 'FTP', FakeFTP)
        admin_client.post('/ftp-upload-users', data=dict(
            ftp_host='ftp.example.com', ftp_port='21', ftp_username='u',
            ftp_password='p', ftp_path='/data'))
        with app.app_context():
            new = User.query.filter_by(email_hash=hash_email(email, app.config['ENCRYPTION_KEY'])).first()
            assert new is not None
            assert new.must_change_password is True
            assert new.status == 'Active'


# ---------------------------------------------------------------------------
# Login lockout expires
# ---------------------------------------------------------------------------

class TestLoginLockout:
    PASSWORD = 'CorrectHorse1!'

    @pytest.fixture()
    def account(self, app, db_objs):
        """A fresh user with a known password and a client of its own."""
        email = f'{_uid()}@example.com'
        user_id = db_objs.user()
        from main import db
        from application.models import User
        with app.app_context():
            u = db.session.get(User, user_id)
            u.email = email
            u.password_hash = generate_password_hash(self.PASSWORD)
            db.session.commit()
        return user_id, email, app.test_client()

    def _set(self, app, user_id, **fields):
        from main import db
        from application.models import User
        with app.app_context():
            u = db.session.get(User, user_id)
            for k, v in fields.items():
                setattr(u, k, v)
            db.session.commit()

    def _login(self, client, email, password):
        return client.post('/login', data={'email': email, 'password': password})

    def test_five_failures_lock_for_a_while(self, app, account):
        from application.routes import LOCKOUT_ATTEMPTS
        user_id, email, client = account
        for _ in range(LOCKOUT_ATTEMPTS):
            self._login(client, email, 'wrong-password')
        assert _user(app, user_id).locked_until is not None
        rv = self._login(client, email, self.PASSWORD)  # right password, still locked
        assert rv.status_code == 200
        assert b'temporarily locked' in rv.data

    def test_expired_lock_lets_user_in(self, app, account):
        user_id, email, client = account
        self._set(app, user_id, failed_attempts=5,
                  locked_until=datetime.now(timezone.utc) - timedelta(minutes=1))
        rv = self._login(client, email, self.PASSWORD)
        assert rv.status_code == 302
        u = _user(app, user_id)
        assert u.failed_attempts == 0 and u.locked_until is None

    def test_lock_from_before_timed_locks_has_expired(self, app, account):
        user_id, email, client = account
        self._set(app, user_id, failed_attempts=5, locked_until=None)
        assert self._login(client, email, self.PASSWORD).status_code == 302

    def test_admin_save_clears_lock(self, app, admin_client, account):
        from tests.test_bug_fixes import _user_form
        user_id, _, _ = account
        self._set(app, user_id, failed_attempts=5,
                  locked_until=datetime.now(timezone.utc) + timedelta(minutes=10))
        assert admin_client.post(f'/edit_user/{user_id}', data=_user_form(app, user_id)).status_code == 302
        assert _user(app, user_id).locked_until is None


# ---------------------------------------------------------------------------
# Non-admins only see their own site
# ---------------------------------------------------------------------------

@pytest.fixture()
def other_site(app, db_objs):
    """A second site with a device and a patron, plus their ids and identifiers."""
    from application.models import Device, Patron
    site_id = db_objs.site()
    device_id = db_objs.device(site=site_id)
    patron_id = db_objs.patron(site=site_id)
    return dict(site=site_id, device=device_id, patron=patron_id,
                serial=db_objs.get(Device, device_id).serial_num,
                badge=db_objs.get(Patron, patron_id).badge_id)


@pytest.fixture()
def tech_client(app, db_objs):
    """A Technician at Test School, logged in on a client of its own."""
    user_id = db_objs.user(role_id=_role_id(app, 'Technician'))
    client = app.test_client()
    with client.session_transaction() as sess:
        sess['_user_id'] = str(user_id)
        sess['_fresh'] = True
    return client


class TestSiteAccess:
    def test_list_pages_ignore_other_site_filter(self, tech_client, other_site):
        for url in ('/devices', '/'):
            rv = tech_client.get(f"{url}?site_filter={other_site['site']}")
            assert rv.status_code == 200
            assert other_site['serial'].encode() not in rv.data
        rv = tech_client.get(f"/patrons?site_filter={other_site['site']}")
        assert rv.status_code == 200
        assert other_site['badge'].encode() not in rv.data

    def test_no_all_sites_option(self, tech_client):
        assert b'All Sites' not in tech_client.get('/devices').data

    def test_admin_still_sees_other_sites(self, admin_client, other_site):
        rv = admin_client.get(f"/devices?site_filter={other_site['site']}")
        assert other_site['serial'].encode() in rv.data
        assert b'All Sites' in rv.data

    def test_other_site_device_and_patron_pages_are_forbidden(self, tech_client, db_objs, other_site):
        # Their own site's records open fine, so the 403s below are about the site.
        assert tech_client.get(f'/edit_device/{db_objs.device()}').status_code == 200
        assert tech_client.get(f'/patron_details/{db_objs.patron()}').status_code == 200
        assert tech_client.get(f"/edit_device/{other_site['device']}").status_code == 403
        assert tech_client.post(f"/checkin_device/{other_site['device']}").status_code == 403
        assert tech_client.post(f"/delete_device/{other_site['device']}").status_code == 403
        assert tech_client.post(f"/device/{other_site['device']}/add_comment",
                                data={'content': 'x'}).status_code == 403
        assert tech_client.get(f"/patron_details/{other_site['patron']}").status_code == 403

    def test_searches_only_return_own_site(self, tech_client, other_site):
        assert tech_client.get(f"/search_patrons?q={other_site['badge']}").get_json() == []
        assert tech_client.get(f"/search_available_devices?q={other_site['serial']}").get_json() == []

    def test_cannot_assign_other_site_patron(self, app, tech_client, db_objs, other_site):
        from tests.test_bug_fixes import _device_form
        own_device = db_objs.device()
        assert tech_client.post(f"/assign_device/{other_site['patron']}",
                                data={'device_id': own_device}).status_code == 403
        rv = tech_client.post(f'/edit_device/{own_device}',
                              data=_device_form(app, own_device, assigned_to_id=other_site['patron']))
        assert rv.status_code == 403

    def test_bulk_device_import_rejects_other_site(self, app, tech_client, db_objs, other_site):
        from main import db
        from application.models import Category, Device, Site
        category_id = db_objs.category()
        with app.app_context():
            category_name = db.session.get(Category, category_id).category_name
            site_name = db.session.get(Site, other_site['site']).site_name
        serial = f'SN-{_uid()}'
        csv = ('category_name,serial_num,brand_name,model_name,device_condition,site_name\n'
               f'{category_name},{serial},Dell,Latitude,new,{site_name}\n')
        rv = tech_client.post('/bulk_upload_devices',
                              data={'csvFile': (io.BytesIO(csv.encode()), 'devices.csv')},
                              content_type='multipart/form-data')
        assert rv.status_code == 200
        assert b'only import devices for your own site' in rv.data
        with app.app_context():
            assert Device.query.filter_by(serial_num=serial).first() is None
