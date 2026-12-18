def input_polynomial(order):
    coeffs = []
    print(f"Enter the coefficients for polynomial of degree {order}:")
    for i in range(order, -1, -1):
        while True:
            try:
                coef = float(input(f"Coefficient for x^{i}: "))
                coeffs.append(coef)
                break
            except ValueError:
                print("Invalid input. Please enter a number.")
    return coeffs


def add_polynomials(p1, p2):
    """
    Function to add two polynomials represented by lists of coefficients.
    Returns a list of coefficients representing the sum.
    """
    # Make both polynomials same length
    if len(p1) < len(p2):
        p1 = [0] * (len(p2) - len(p1)) + p1
    elif len(p2) < len(p1):
        p2 = [0] * (len(p1) - len(p2)) + p2

    return [a + b for a, b in zip(p1, p2)]


def display_polynomial(coeffs):
    """
    Display polynomial in human-readable format
    """
    terms = []
    degree = len(coeffs) - 1

    for i, coef in enumerate(coeffs):
        if coef != 0:
            sign = "+" if coef > 0 and i != 0 else ""
            term = f"{sign}{coef}"
            if degree - i > 0:
                term += f"x^{degree - i}"
            terms.append(term)

    return " ".join(terms) if terms else "0"


# Interactive part
if __name__ == "__main__":
    try:
        deg1 = int(input("Enter degree of the first polynomial: "))
        poly1 = input_polynomial(deg1)

        deg2 = int(input("Enter degree of the second polynomial: "))
        poly2 = input_polynomial(deg2)

        sum_poly = add_polynomials(poly1, poly2)

        print("\nFirst Polynomial: ", display_polynomial(poly1))
        print("Second Polynomial:", display_polynomial(poly2))
        print("Sum Polynomial:   ", display_polynomial(sum_poly))

    except ValueError:
        print("Invalid input. Please enter integer values for degrees.")
