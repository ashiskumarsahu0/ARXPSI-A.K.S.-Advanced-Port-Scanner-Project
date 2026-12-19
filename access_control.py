
from functools import wraps


ROLE_PERMISSIONS = {
    "ADMIN": {
        "view_dashboard",
        "view_scans",
        "run_scan",
        "view_reports",
        "manage_users",
        "view_audit_logs",
        "manage_settings"
    },

    "ANALYST": {
        "view_dashboard",
        "view_scans",
        "run_scan",
        "view_reports"
    },

    "VIEWER": {
        "view_dashboard",
        "view_scans",
        "view_reports"
    }
}


def has_permission(user, permission):
    if not isinstance(user, dict):
        return False

    role = user.get("role")

    if role not in ROLE_PERMISSIONS:
        return False

    return permission in ROLE_PERMISSIONS[role]


def require_permission(permission):
    def decorator(function):

        @wraps(function)
        def wrapper(user, *args, **kwargs):

            if not has_permission(user, permission):
                raise PermissionError(
                    f"Access denied: {permission}"
                )

            return function(user, *args, **kwargs)

        return wrapper

    return decorator


@require_permission("manage_users")
def manage_users_action(user):
    return "User management authorized."


@require_permission("run_scan")
def run_scan_action(user):
    return "Scan permission granted."
