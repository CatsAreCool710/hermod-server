-- Suspending a member also cancels outstanding email resets, even if
-- the suspension ends before the next maintenance pass.
CREATE TRIGGER suspend_mail_resets AFTER UPDATE OF suspended_until ON users
WHEN NEW.suspended_until > unixepoch()
BEGIN
    DELETE FROM email_resets WHERE account = NEW.id;
    DELETE FROM email_challenges WHERE account = NEW.id AND purpose = 'reset';
END;
