"""
Tests for the review recommendations:

  - the scheduler runs in only one process (lock file) and can be switched off
  - assigning and returning a device is recorded in the device history
  - every patron import shares one importer (case-insensitive role, bad rows skipped)
  - every user import shares one importer (bad role_id stops the whole file)
"""
import fcntl
import ftplib
import io
import os

import pytest
from flask import Flask

from tests.conftest import _uid
from tests.test_bug_fixes import FakeFTP, _users_csv


# ---------------------------------------------------------------------------
# Scheduler: one process only
# ---------------------------------------------------------------------------

@pytest.fixture()
def bare_app(tmp_path):
    """A plain, non-testing Flask app whose instance folder is a temp dir."""
    return Flask(__name__, instance_path=str(tmp_path))


@pytest.fixture()
def start_calls(monkeypatch):
    """Record scheduler.start() calls instead of starting a real scheduler."""
    import main
    calls = []
    monkeypatch.setattr(main.scheduler, 'start', lambda: calls.append(1))
    monkeypatch.setattr(type(main.scheduler), 'running', property(lambda self: False))
    monkeypatch.delenv('RUN_SCHEDULER', raising=False)
    return calls


class TestSchedulerStartup:
    def test_first_process_starts_scheduler(self, bare_app, start_calls):
        from main import _start_scheduler
        _start_scheduler(bare_app)
        assert start_calls == [1]
        bare_app.extensions['scheduler_lock'].close()

    def test_skipped_when_another_process_holds_the_lock(self, bare_app, start_calls):
        from main import _start_scheduler
        with open(os.path.join(bare_app.instance_path, 'scheduler.lock'), 'w') as other:
            fcntl.flock(other, fcntl.LOCK_EX | fcntl.LOCK_NB)  # another worker got there first
            _start_scheduler(bare_app)
        assert start_calls == []

    def test_run_scheduler_false_turns_it_off(self, bare_app, start_calls, monkeypatch):
        from main import _start_scheduler
        monkeypatch.setenv('RUN_SCHEDULER', 'false')
        _start_scheduler(bare_app)
        assert start_calls == []

    def test_not_started_in_tests(self, app, start_calls):
        from main import _start_scheduler
        _start_scheduler(app)
        assert start_calls == []


# ---------------------------------------------------------------------------
# Device history for assign / return
# ---------------------------------------------------------------------------

class TestDeviceHistory:
    def _fields(self, app, device_id):
        from application.models import DeviceHistory
        with app.app_context():
            return {h.field_name for h in DeviceHistory.query.filter_by(device_id=device_id)}

    def test_assign_and_return_are_logged(self, app, admin_client, db_objs):
        device_id = db_objs.device()
        patron_id = db_objs.patron()
        admin_client.post(f'/assign_device/{patron_id}', data={'device_id': device_id})
        assert 'Assigned To' in self._fields(app, device_id)
        admin_client.post(f'/return_device/{device_id}')
        assert 'Return Date' in self._fields(app, device_id)


# ---------------------------------------------------------------------------
# Shared importers
# ---------------------------------------------------------------------------

PATRON_HEADER = 'badge_id,first_name,last_name,email,grade,status,rm_num,role_name,site_name\n'


def _patron_row(badge, role='staff', site='test school'):
    return f'{badge},Pat,Ron,{badge}@example.com,5,Active,1,{role},{site}\n'


class TestPatronImports:
    def _badges_exist(self, app, *badges):
        from application.models import Patron
        with app.app_context():
            return [Patron.query.filter_by(badge_id=b).first() is not None for b in badges]

    @pytest.mark.parametrize('url', ['/bulk-upload-patrons-csv', '/bulk-upload-patrons'])
    def test_upload_pages_match_role_and_site_case_insensitively_and_skip_bad_rows(self, app, admin_client, url):
        good, bad = f'B{_uid()}', f'B{_uid()}'
        csv = PATRON_HEADER + _patron_row(good) + _patron_row(bad, role='No Such Role')
        rv = admin_client.post(url, data={'csvFile': (io.BytesIO(csv.encode()), 'patrons.csv')},
                               content_type='multipart/form-data')
        assert rv.status_code in (200, 302)
        assert self._badges_exist(app, good, bad) == [True, False]

    def test_ftp_patrons_skip_bad_rows_instead_of_failing_the_file(self, app, admin_client, monkeypatch):
        from application.models import BulkUploadLog
        good, bad = f'B{_uid()}', f'B{_uid()}'
        FakeFTP.files = {
            '/data/users.csv': _users_csv(app),
            '/data/patrons.csv': (PATRON_HEADER + _patron_row(bad, site='Nowhere') + _patron_row(good)).encode(),
        }
        monkeypatch.setattr(ftplib, 'FTP', FakeFTP)
        admin_client.post('/ftp-upload-users', data=dict(
            ftp_host='ftp.example.com', ftp_port='21', ftp_username='u', ftp_password='p', ftp_path='/data'))
        assert self._badges_exist(app, good, bad) == [True, False]
        with app.app_context():
            log = BulkUploadLog.query.filter_by(filename='[FTP Patrons] patrons.csv') \
                .order_by(BulkUploadLog.id.desc()).first()
            assert log.status == 'error' and "Site 'Nowhere' not found" in log.error_message


class TestUserImports:
    def test_unknown_role_id_rejects_the_whole_file(self, app, admin_client):
        from application.models import BulkUploadLog, User
        from application.utils import hash_email
        email = f'{_uid()}@example.com'
        csv = ('first_name,last_name,email,role_id,site_name,rm_num\n'
               f'New,Person,{email},99999,Test School,1\n')
        admin_client.post('/bulk-upload-users',
                          data={'csvFile': (io.BytesIO(csv.encode()), 'users.csv')},
                          content_type='multipart/form-data')
        with app.app_context():
            assert User.query.filter_by(email_hash=hash_email(email, app.config['ENCRYPTION_KEY'])).first() is None
            log = BulkUploadLog.query.order_by(BulkUploadLog.id.desc()).first()
            assert log.status == 'error' and "role_id '99999'" in log.error_message
