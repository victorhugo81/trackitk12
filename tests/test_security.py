"""
Security regression tests:

  - sessions end when an account is deactivated or its password changes
  - technicians can't change their own site/role/status/email through Edit User,
    and only see users at their own site
  - the login page gives one message for every failure (no account enumeration)
  - logout is POST-only (see test_routes.py)
  - the plain Staff role can't see devices
  - values from the database are escaped before scripts put them into HTML
"""
import pytest
from werkzeug.security import generate_password_hash

from tests.conftest import _uid, login_as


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


def _update_user(app, user_id, **fields):
    from main import db
    from application.models import User
    with app.app_context():
        user = db.session.get(User, user_id)
        for attr, value in fields.items():
            setattr(user, attr, value)
        db.session.commit()


def _logged_in(client):
    """True if the client's session is accepted (a protected page loads instead of redirecting)."""
    return client.get('/profile').status_code == 200


@pytest.fixture()
def user_client(app, db_objs):
    """A Staff user logged in on a client of its own. Returns (user_id, client)."""
    user_id = db_objs.user()
    client = app.test_client()
    login_as(app, client, user_id)
    return user_id, client


# ---------------------------------------------------------------------------
# Sessions
# ---------------------------------------------------------------------------

class TestSessions:
    def test_deactivated_user_is_logged_out(self, app, user_client):
        user_id, client = user_client
        assert _logged_in(client)
        _update_user(app, user_id, status='Inactive')
        assert not _logged_in(client)

    def test_password_reset_by_admin_ends_sessions(self, app, admin_client, user_client):
        from tests.test_bug_fixes import _user_form
        user_id, client = user_client
        assert _logged_in(client)
        rv = admin_client.post(f'/edit_user/{user_id}',
                               data=_user_form(app, user_id, password='BrandNewPass1!x'))
        assert rv.status_code == 302
        assert not _logged_in(client)

    def test_own_password_change_keeps_this_session_and_ends_others(self, app, db_objs):
        user_id = db_objs.user()
        _update_user(app, user_id, password_hash=generate_password_hash('OldPassword1!x'))
        here, elsewhere = app.test_client(), app.test_client()
        login_as(app, here, user_id)
        login_as(app, elsewhere, user_id)
        rv = here.post('/profile', data=dict(current_password='OldPassword1!x',
                                             password='NewPassword1!x', confirm_password='NewPassword1!x'))
        assert rv.status_code == 302
        assert _logged_in(here)
        assert not _logged_in(elsewhere)

    def test_old_session_format_is_rejected(self, app, db_objs):
        user_id = db_objs.user()
        client = app.test_client()
        with client.session_transaction() as sess:
            sess['_user_id'] = str(user_id)  # format used before this fix
            sess['_fresh'] = True
        assert not _logged_in(client)

    def test_forged_session_token_is_rejected(self, app, db_objs):
        user_id = db_objs.user()
        client = app.test_client()
        with client.session_transaction() as sess:
            sess['_user_id'] = f'{user_id}:0000000000000000'
        assert not _logged_in(client)

    def test_session_token_does_not_reveal_password_hash(self, app, db_objs):
        from main import db
        from application.models import User
        with app.app_context():
            user = db.session.get(User, db_objs.user())
            assert user.session_token not in user.password_hash


# ---------------------------------------------------------------------------
# Edit User and the Users page for technicians
# ---------------------------------------------------------------------------

@pytest.fixture()
def tech(app, db_objs):
    """A Technician at Test School. Returns (user_id, client)."""
    user_id = db_objs.user(role_id=_role_id(app, 'Technician'))
    client = app.test_client()
    login_as(app, client, user_id)
    return user_id, client


class TestTechnicianUserEditing:
    def test_cannot_move_self_to_another_site(self, app, db_objs, tech):
        from tests.test_bug_fixes import _user_form
        from application.models import User
        tech_id, client = tech
        home = db_objs.get(User, tech_id).site_id
        other_site = db_objs.site()
        rv = client.post(f'/edit_user/{tech_id}', data=_user_form(app, tech_id, site_id=other_site))
        assert rv.status_code == 403
        assert db_objs.get(User, tech_id).site_id == home

    def test_cannot_deactivate_staff(self, app, db_objs, tech):
        from tests.test_bug_fixes import _user_form
        from application.models import User
        _, client = tech
        staff_id = db_objs.user()
        rv = client.post(f'/edit_user/{staff_id}', data=_user_form(app, staff_id, status='Inactive'))
        assert rv.status_code == 403
        assert db_objs.get(User, staff_id).status == 'Active'

    def test_can_view_own_site_staff_but_not_other_sites(self, db_objs, tech):
        _, client = tech
        assert client.get(f'/edit_user/{db_objs.user()}').status_code == 200
        assert client.get(f'/edit_user/{db_objs.user(site=db_objs.site())}').status_code == 403

    def test_no_save_button_for_technicians(self, tech):
        tech_id, client = tech
        assert b'Save User' not in client.get(f'/edit_user/{tech_id}').data

    def test_users_page_only_lists_own_site(self, app, db_objs, tech):
        from application.models import User
        _, client = tech
        other = db_objs.get(User, db_objs.user(site=db_objs.site()))
        # (no search term: the page shows it back in the search box)
        rv = client.get(f'/users?site_filter={other.site_id}&per_page=100')
        assert rv.status_code == 200
        assert other.last_name.encode() not in rv.data


# ---------------------------------------------------------------------------
# Login messages
# ---------------------------------------------------------------------------

class TestLoginMessages:
    PASSWORD = 'RightPassword1!x'

    def _message(self, app, email, password):
        rv = app.test_client().post('/login', data={'email': email, 'password': password})
        assert rv.status_code == 200
        text = rv.data.decode()
        start = text.index('Login failed')
        return text[start:text.index('<', start)]

    def test_same_message_for_every_failure(self, app, db_objs):
        from datetime import datetime, timedelta, timezone
        from main import db
        from application.models import User

        def account(**fields):
            user_id = db_objs.user()
            email = f'{_uid()}@example.com'
            _update_user(app, user_id, email=email, password_hash=generate_password_hash(self.PASSWORD), **fields)
            return email

        normal = account()
        locked = account(failed_attempts=5, locked_until=datetime.now(timezone.utc) + timedelta(minutes=10))
        inactive = account(status='Inactive')

        messages = {
            self._message(app, f'nobody-{_uid()}@example.com', self.PASSWORD),  # no such account
            self._message(app, normal, 'wrong-password'),                       # wrong password
            self._message(app, locked, self.PASSWORD),                          # locked
            self._message(app, inactive, self.PASSWORD),                        # inactive
        }
        assert len(messages) == 1


# ---------------------------------------------------------------------------
# Staff role and devices
# ---------------------------------------------------------------------------

class TestStaffDeviceAccess:
    @pytest.mark.parametrize('url', ['/devices', '/devices/export', '/search_available_devices?q=a'])
    def test_staff_refused(self, staff_client, url):
        assert staff_client.get(url).status_code == 403

    def test_devices_menu_hidden_for_staff(self, staff_client):
        assert b'nav-link-text">Devices<' not in staff_client.get('/profile').data

    def test_devices_menu_shown_for_admin(self, admin_client):
        assert b'nav-link-text">Devices<' in admin_client.get('/profile').data


# ---------------------------------------------------------------------------
# Escaping in page scripts
# ---------------------------------------------------------------------------

class TestScriptEscaping:
    @pytest.mark.parametrize('url', ['/add_device'])
    def test_patron_picker_escapes_values(self, admin_client, url):
        html = admin_client.get(url).data.decode()
        assert '${esc(p.name)}' in html and '${p.name}' not in html

    def test_edit_device_patron_picker_escapes_values(self, admin_client, db_objs):
        html = admin_client.get(f'/edit_device/{db_objs.device()}').data.decode()
        assert '${esc(p.name)}' in html and '${p.name}' not in html
