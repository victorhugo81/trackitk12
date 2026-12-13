"""
Background jobs run by APScheduler.

main.py and the FTP settings page register run_org_ftp_schedule() as the
'org_ftp_schedule' cron job. Jobs run outside any web request, so each one
pushes its own Flask application context.
"""
import logging
import posixpath
from datetime import datetime, timezone

logger = logging.getLogger(__name__)


def run_org_ftp_schedule():
    """Scheduled FTP import, using the credentials saved on the Organization.

    Runs the same import as the "Import from FTP" button (routes._ftp_import),
    skipping days outside the schedule's start/stop dates, and records the
    outcome in Organization.ftp_last_run_at / ftp_last_run_status.
    """
    from main import db, scheduler

    with scheduler.app.app_context():
        from flask import current_app
        from application.models import Organization, BulkUploadLog
        from application.utils import decrypt_mail_password
        from application.routes import _ftp_import

        org = db.session.get(Organization, 1)
        if not org or not org.ftp_schedule_enabled:
            return

        today = datetime.now(timezone.utc).date()
        if org.ftp_schedule_start_date and today < org.ftp_schedule_start_date:
            logger.info('Scheduled FTP import skipped: before start date (%s).', org.ftp_schedule_start_date)
            return
        if org.ftp_schedule_stop_date and today > org.ftp_schedule_stop_date:
            logger.info('Scheduled FTP import skipped: past stop date (%s).', org.ftp_schedule_stop_date)
            return

        key = current_app.config['ENCRYPTION_KEY']
        ftp_host = decrypt_mail_password(org.ftp_host_enc or '', key)
        username = decrypt_mail_password(org.ftp_username_enc or '', key)
        password = decrypt_mail_password(org.ftp_password_enc or '', key)
        ftp_path = org.ftp_path or ''
        if ftp_path.lower().endswith('.csv'):  # older settings stored the file, not the folder
            ftp_path = posixpath.dirname(ftp_path)
        ftp_dir = ftp_path.rstrip('/')

        if not all([ftp_host, username, ftp_dir]):
            logger.warning('Scheduled FTP import skipped: FTP host, username or folder is not saved.')
            return

        try:
            result = _ftp_import(ftp_host, org.ftp_port or 21, username, password, ftp_dir,
                                 bool(org.ftp_use_tls), uploaded_by_id=None, label='FTP Scheduled')
            status = 'error' if result['patrons_error'] else 'success'
            logger.info('Scheduled FTP import: %s users added, %s updated, %s deactivated.',
                        result['users_added'], result['users_updated'], result['users_deactivated'])
        except Exception as e:
            db.session.rollback()
            status = 'error'
            logger.error('Scheduled FTP import failed: %s', e, exc_info=True)
            db.session.add(BulkUploadLog(
                filename='[FTP Scheduled] users.csv',
                status='error',
                error_message=str(e),
            ))

        org = db.session.get(Organization, 1)
        org.ftp_last_run_at = datetime.now(timezone.utc)
        org.ftp_last_run_status = status
        try:
            db.session.commit()
        except Exception:
            db.session.rollback()
            logger.error('Could not record the scheduled FTP import result.', exc_info=True)
