
from database.neon_connection import get_neon_connection


def test_permissions():
    with get_neon_connection() as connection:
        with connection.cursor() as cursor:

            cursor.execute("SELECT current_user")
            user = cursor.fetchone()["current_user"]

            print("Connected user:", user)

            cursor.execute("""
                SELECT
                    has_table_privilege(
                        current_user,
                        'public.users',
                        'SELECT'
                    ) AS can_read_users,
                    has_table_privilege(
                        current_user,
                        'public.users',
                        'UPDATE'
                    ) AS can_update_users,
                    has_table_privilege(
                        current_user,
                        'public.user_activity_logs',
                        'INSERT'
                    ) AS can_insert_logs,
                    has_table_privilege(
                        current_user,
                        'public.user_activity_logs',
                        'DELETE'
                    ) AS can_delete_logs,
                    has_table_privilege(
                        current_user,
                        'public.user_activity_logs',
                        'TRUNCATE'
                    ) AS can_truncate_logs
            """)

            permissions = cursor.fetchone()

            for permission, allowed in permissions.items():
                print(f"{permission}: {allowed}")

            assert user == "arxpsi_app"
            assert permissions["can_read_users"] is True
            assert permissions["can_insert_logs"] is True
            assert permissions["can_delete_logs"] is False
            assert permissions["can_truncate_logs"] is False

            print("\nPermission verification passed!")


if __name__ == "__main__":
    test_permissions()
