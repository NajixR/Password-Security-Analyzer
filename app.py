import string
import hashlib
import math
import secrets
import getpass
import requests

URL = "https://api.pwnedpasswords.com/range/"
USER_AGENT = "NR-Password_Security/1.0"

all_chars = ["#!£%&*/"]
all_chars.append(string.ascii_lowercase)
all_chars.append(string.ascii_uppercase)
all_chars.append(string.digits)
split_chars = []
for biglist in all_chars:
    for c in biglist:
        split_chars.append(c)


def Entropy_Count(password):
    has_lower = False
    has_upper = False
    has_digit = False
    has_punct = False
    has_space = False

    for char in password:
        if char.islower():
            has_lower = True
        elif char.isupper():
            has_upper = True
        elif char.isdigit():
            has_digit = True
        elif char in string.punctuation or char == "£":
            has_punct = True
        elif char == " ":
            has_space = True

    pool = 0
    if has_lower:
        pool += 26
    if has_upper:
        pool += 26
    if has_digit:
        pool += 10
    if has_punct:
        pool += len(string.punctuation)
    if has_space:
        pool += 1

    if pool == 0:
        return 0  # can't log 0

    entropyCount = len(password) * math.log2(pool)

    return round(entropyCount, 2)


def validation(password):
    recommendations = []
    rating = ""

    if len(password) < 8:
        recommendations.append("Passwords should contain atleast 8 characters.")
    if not any(char.isupper() for char in password):
        recommendations.append("Passwords should atleast have one upper case character.")
    if not any(char.islower() for char in password):
        recommendations.append("Passwords should atleast have one lower case character.")
    if not any(char.isdigit() for char in password):
        recommendations.append("Passwords should atleast have one digit.")
    if not any(char in string.punctuation or char == "£" for char in password):
        recommendations.append("Passwords should atleast have one special character.")

    entropy = Entropy_Count(password)

    if entropy < 40 or len(password) < 8:
        rating = "Weak"
    elif entropy < 60:
        rating = "Moderate"
    elif entropy < 80:
        rating = "Strong"
    else:
        rating = "Very Strong"

    return recommendations, rating


def breachCheck(password: str):
    try:
        hash = hashlib.sha1(password.encode("utf-8")).hexdigest().upper()

        prehash = hash[:5]
        posthash = hash[5:]

        headers = {
            "User-Agent": USER_AGENT,
            "Add-Padding": "True"
        }

        response = requests.get(f"{URL}{prehash}", headers=headers, timeout=10)
        response.raise_for_status()

        for line in response.text.splitlines():
            post, count = line.split(":")
            if secrets.compare_digest(post, posthash):
                return int(count)
        return 0

    except (ValueError, requests.RequestException) as err:
        print(err)
        return None


def generation(length):
    new_password = []
    for i in range(length):
        new_password.append(secrets.choice(split_chars))
    secrets.SystemRandom().shuffle(new_password)

    complete_password = "".join(new_password)
    return complete_password


def main() -> None:
    print("""Type 1, 2 or 3 for:
    1. Password strength
    2. Password Generation
    """)

    choice = input()

    if choice == "1":
        password = getpass.getpass("Enter pass: ")
        feedback, rating = validation(password)
        for item in feedback:
            print(item)
        print("Your password is " + rating)

        breach = breachCheck(password)

        if breach is None:
            print("Could not check breaches right now.")
        elif breach == 0:
            print("No breaches found.")
        else:
            print("Breaches found! Recommended to change your password.")
    elif choice == "2":
        try:
            length = int(input("How many characters would you like in your password?: "))
        except ValueError:
            print("Invalid number. Using 8 characters.")
            length = 8

        if length < 8:
            print("Password must be atleast 8 characters long.")
            print("Generated password will be 8 characters long insetead.")
            length = 8

        print(generation(length))
    else:
        print("Please choose an option from the list!")


if __name__ == "__main__":
    main()