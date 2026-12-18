class Person:
    def __init__(self, name, age, ssn):
        self.name = name         
        self._age = age         
        self.__ssn = ssn        

    def display_public(self):
        print(f"[public] Name: {self.name}, Age: {self._age}")

    def get_ssn(self):
        """Safe accessor for private attribute"""
        return self.__ssn

    def _protected_method(self):
        print(f"[protected] This is a protected method for {self.name}")

    def __private_method(self):
        print(f"[private] This is a private method for {self.name}")

    def call_private(self):
        """Class itself can call its private method."""
        self.__private_method()


def main():
    print("ACCESS PROTECTION DEMO")

    name = input("Enter name: ")
    try:
        age = int(input("Enter age: "))
    except ValueError:
        age = 30

    ssn = input("Enter SSN-like id: ")

    p = Person(name, age, ssn)

    print("\n-> Using public method to display info:")
    p.display_public()

    print("\n-> Direct access to public attribute:")
    print("Name:", p.name)

    print("\n-> Accessing protected attribute:")
    print("_age:", p._age)

    print("\n-> Trying direct access to private attribute __ssn:")
    try:
        print("__ssn:", p.__ssn)   # AttributeError
    except Exception:
        print("Error: Cannot access private attribute directly")

    print("\n-> Accessing private via getter (safe):")
    print("SSN via getter:", p.get_ssn())

    print("\n-> Calling class method that calls private method internally:")
    p.call_private()

    print("\n-> Demonstrating name-mangling access:")
    print("Accessing via p._Person__ssn:", p._Person__ssn)

    print("\nDemo complete.")


main()
