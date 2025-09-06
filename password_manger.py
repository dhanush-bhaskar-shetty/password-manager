import os
import base64
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.backends import default_backend


def write_key():
    key = os.urandom(16)  
    with open("key.key", "wb") as key_file:
        key_file.write(key)


def load_key():
    with open("key.key", "rb") as file:
        return file.read()


if not os.path.exists("key.key"):
    write_key()


master_pwd = input("Enter the master password: ").encode()
keys = load_key()

kdf = PBKDF2HMAC(
    algorithm=hashes.SHA256(),
    length=32,
    salt=keys,
    iterations=390000,
    backend=default_backend()
)

key = base64.urlsafe_b64encode(kdf.derive(master_pwd))
fer = Fernet(key)


def view():
    if not os.path.exists("passwords.txt"):
        print("No saved passwords yet.")
        return

    with open("passwords.txt", "r") as f:
        for line in f.readlines():
            data = line.rstrip()
            user, password1 = data.split(" | ")
            try:
                print("User:", user, ", Password:", fer.decrypt(password1.encode()).decode())
            except:
                print("Could not decrypt password for", user)


def add():
    name = input("Account name: ")
    pwd = input("Password: ")
    with open("passwords.txt", "a") as f:
        f.write(name + " | " + fer.encrypt(pwd.encode()).decode() + "\n")


while True:
    mode = input("Would you like to add a new password or view the existing ones (view/add) or press q to quit: ").lower()
    if mode == "q":
        break
    elif mode == "view":
        view()
    elif mode == "add":
        add()
    else:
        print("Invalid mode")

    

