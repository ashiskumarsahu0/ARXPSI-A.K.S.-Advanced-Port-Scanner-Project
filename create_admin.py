
from getpass import getpass

from security.user_manager import create_user, initialize_auth_database


def main():
    initialize_auth_database()

    print("\nARXPSI - Create Administrator")
    print("-" * 35)

    username = input("Administrator username: ").strip()
    password = getpass("Administrator password: ")
    confirm = getpass("Confirm password: ")

    if password != confirm:
        print("Error: Passwords do not match.")
        return

    try:
        user_id = create_user(
            username=username,
            password=password,
            role="ADMIN"
        )

        print("\nAdministrator created successfully!")
        print("User ID:", user_id)

    except (ValueError, TypeError) as error:
        print("Error:", error)


if __name__ == "__main__":
    main()
