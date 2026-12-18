class Vehicle:
    def __init__(self, make, model):
        self.make = make
        self.model = model

    def start(self):
        print(f"{self.make} {self.model} -> Vehicle started.")

    def stop(self):
        print(f"{self.make} {self.model} -> Vehicle stopped.")

    def details(self):
        return f"Vehicle: {self.make} {self.model}"


class Car(Vehicle):
    def __init__(self, make, model, num_doors):
        super().__init__(make, model)
        self.num_doors = num_doors

    def details(self):
        # overridden method using super()
        base = super().details()
        return f"{base}, Doors: {self.num_doors}"

    def open_trunk(self):
        print(f"{self.make} {self.model} -> Trunk opened.")


class Bike(Vehicle):
    def __init__(self, make, model, has_gears):
        super().__init__(make, model)
        self.has_gears = has_gears

    def details(self):
        base = super().details()
        gears = "Yes" if self.has_gears else "No"
        return f"{base}, Gears: {gears}"

    def kickstart(self):
        print(f"{self.make} {self.model} -> Kickstart used.")


def main():
    print("INHERITANCE DEMO")

    # create objects
    c = Car("Toyota", "Corolla", 4)
    b = Bike("Hero", "Splendor", True)

    vehicles = [c, b]

    for v in vehicles:
        print("\n" + v.details())
        v.start()

        if isinstance(v, Car):
            v.open_trunk()
        if isinstance(v, Bike):
            v.kickstart()

        v.stop()

    # polymorphism demonstration
    print("\nPolymorphism check:")
    for v in vehicles:
        print(v.details())

    print("\nDemo complete.")


main()
