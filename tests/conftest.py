"""
Pytest configuration and shared fixtures for the TrackITk12 test suite.
"""
import uuid

import pytest
from werkzeug.security import generate_password_hash

# Test credentials — used across all tests
ADMIN_EMAIL    = 'admin@example.com'
ADMIN_PASSWORD = 'AdminPass1!'
USER_EMAIL     = 'staff@example.com'
USER_PASSWORD  = 'StaffPass1!'


@pytest.fixture(scope='session')
def app():
    """Create the Flask application configured for testing."""
    import sys, os
    # Ensure the project root is on the path so 'main' can be imported
    sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

    from main import create_app, db as _db

    application = create_app('testing')

    with application.app_context():
        _db.create_all()
        _seed_test_data(application, _db)

    yield application

    # Teardown — stop the scheduler so it doesn't linger after the session
    with application.app_context():
        try:
            from main import scheduler
            if scheduler.running:
                scheduler.shutdown(wait=False)
        except Exception:
            pass


def _seed_test_data(application, db):
    """Insert the minimum data needed by the tests."""
    from application.models import Role, Site, User, Organization

    # Organization row (required by some dashboard queries)
    if not Organization.query.first():
        org = Organization(
            organization_name='Test District',
            site_version='1.0',
        )
        db.session.add(org)
        db.session.flush()

    # Roles
    admin_role = Role.query.filter_by(role_name='Admin').first()
    if not admin_role:
        admin_role = Role(role_name='Admin')
        db.session.add(admin_role)

    staff_role = Role.query.filter_by(role_name='Staff').first()
    if not staff_role:
        staff_role = Role(role_name='Staff')
        db.session.add(staff_role)

    db.session.flush()

    # Site
    site = Site.query.filter_by(site_name='Test School').first()
    if not site:
        site = Site(
            site_name='Test School',
            site_acronyms='TS',
            site_cds='00-000-0000000',
            site_code='TS001',
            site_address='1 Test Lane',
            site_type='Elementary',
        )
        db.session.add(site)
        db.session.flush()

    # Admin user
    from application.utils import encrypt_field, hash_email
    key = application.config['SECRET_KEY']

    if not User.query.filter_by(email_hash=hash_email(ADMIN_EMAIL, key)).first():
        admin = User(
            first_name='Admin',
            last_name='User',
            email_enc=encrypt_field(ADMIN_EMAIL, key),
            email_hash=hash_email(ADMIN_EMAIL, key),
            status='Active',
            password_hash=generate_password_hash(ADMIN_PASSWORD),
            role_id=admin_role.id,
            site_id=site.id,
        )
        db.session.add(admin)

    # Regular (non-admin) staff user
    if not User.query.filter_by(email_hash=hash_email(USER_EMAIL, key)).first():
        staff = User(
            first_name='Staff',
            last_name='User',
            email_enc=encrypt_field(USER_EMAIL, key),
            email_hash=hash_email(USER_EMAIL, key),
            status='Active',
            password_hash=generate_password_hash(USER_PASSWORD),
            role_id=staff_role.id,
            site_id=site.id,
        )
        db.session.add(staff)

    db.session.commit()


@pytest.fixture(scope='session')
def client(app):
    """A test client for the application (unauthenticated by default)."""
    return app.test_client()


def login(client, email, password):
    """Helper: POST to /login and return the response."""
    return client.post(
        '/login',
        data={'email': email, 'password': password},
        follow_redirects=True,
    )


def logout(client):
    """Helper: POST /logout (CSRF is off in tests)."""
    return client.post('/logout', follow_redirects=True)


def login_as(app, client, user_id):
    """Log `client` in as the user with `user_id` by writing the session directly.

    Uses User.get_id(), the same "<id>:<session token>" value a real login stores.
    """
    from main import db
    from application.models import User
    with app.app_context():
        session_id = db.session.get(User, user_id).get_id()
    with client.session_transaction() as sess:
        sess['_user_id'] = session_id
        sess['_fresh'] = True


def _inject_user(app, client, email):
    """Set the Flask-Login session for *email* directly, bypassing the login form."""
    from application.utils import hash_email
    key = app.config['ENCRYPTION_KEY']
    with app.app_context():
        from application.models import User
        user = User.query.filter_by(email_hash=hash_email(email, key)).first()
        user_id = user.id
    login_as(app, client, user_id)


def _clear_session(client):
    """Remove the Flask-Login session cookie."""
    with client.session_transaction() as sess:
        sess.clear()


@pytest.fixture()
def admin_client(app, client):
    """Test client pre-authenticated as the admin user (via session injection)."""
    _inject_user(app, client, ADMIN_EMAIL)
    yield client
    _clear_session(client)


@pytest.fixture()
def staff_client(app, client):
    """Test client pre-authenticated as a non-admin staff user (via session injection)."""
    _inject_user(app, client, USER_EMAIL)
    yield client
    _clear_session(client)


# ---------------------------------------------------------------------------
# Test-data factory
# ---------------------------------------------------------------------------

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
