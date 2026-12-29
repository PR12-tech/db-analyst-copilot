
import argparse
import random
from datetime import datetime, timedelta
from decimal import Decimal

from sqlalchemy import create_engine, text


# Database connection
DATABASE_URL = (
    "postgresql+psycopg://"
    "analyst_user:local_dev_password"
    "@localhost:5433/db_analyst"
)

engine = create_engine(DATABASE_URL)

# Fixed seed makes data generation reproducible.
rng = random.Random(42)


# --------------------------------------------------
# SAMPLE DATA
# --------------------------------------------------

FIRST_NAMES = [
    "Aarav", "Aditya", "Arjun", "Ishaan", "Rohan",
    "Rahul", "Priya", "Ananya", "Sneha", "Neha",
    "Kavya", "Meera", "Isha", "Diya", "Aditi",
]

LAST_NAMES = [
    "Sharma", "Patel", "Deshmukh", "Joshi",
    "Kulkarni", "Mehta", "Shah", "Reddy",
    "Verma", "Gupta", "Nair", "Singh",
]

REGIONS = [
    "North", "South", "East", "West", "Central"
]

PRODUCTS = [
    ("Laptop Pro 14", "Electronics", 89999),
    ("Laptop Air 13", "Electronics", 74999),
    ("Gaming Laptop X", "Electronics", 109999),
    ("Wireless Mouse", "Accessories", 799),
    ("Mechanical Keyboard", "Accessories", 3499),
    ("USB-C Hub", "Accessories", 1999),
    ("Smartphone X", "Electronics", 54999),
    ("Smartphone Lite", "Electronics", 24999),
    ("Tablet Pro", "Electronics", 39999),
    ("Bluetooth Speaker", "Audio", 2999),
    ("Wireless Headphones", "Audio", 5999),
    ("Noise Cancelling Earbuds", "Audio", 8999),
    ("Smart Watch", "Wearables", 4999),
    ("Fitness Band", "Wearables", 1999),
    ("4K Monitor", "Electronics", 24999),
    ("Webcam HD", "Accessories", 2499),
    ("External SSD 1TB", "Storage", 7999),
    ("External HDD 2TB", "Storage", 5999),
    ("Gaming Mouse Pad", "Accessories", 999),
    ("Laptop Stand", "Accessories", 1499),
    ("Power Bank 20000mAh", "Accessories", 2499),
    ("Fast Charger", "Accessories", 1299),
    ("Digital Camera", "Electronics", 45999),
    ("Camera Tripod", "Accessories", 2999),
    ("Smart TV 43 inch", "Electronics", 32999),
    ("Router WiFi 6", "Networking", 4999),
    ("Portable Projector", "Electronics", 18999),
    ("Microphone USB", "Audio", 3999),
    ("Gaming Controller", "Gaming", 4499),
    ("External SSD 512GB", "Storage", 4499),
]

ORDER_STATUSES = [
    "pending",
    "processing",
    "shipped",
    "delivered",
    "cancelled",
    "refunded",
]

STATUS_WEIGHTS = [10, 15, 15, 45, 10, 5]


# --------------------------------------------------
# HELPER FUNCTIONS
# --------------------------------------------------

def random_datetime(start, end):
    """Generate a random datetime between two dates."""
    difference = end - start
    seconds = rng.randint(0, int(difference.total_seconds()))
    return start + timedelta(seconds=seconds)


def money(value):
    """Convert a number into a two-decimal-place Decimal."""
    return Decimal(str(value)).quantize(Decimal("0.01"))


# --------------------------------------------------
# DATABASE SEEDING
# --------------------------------------------------

def seed_database(reset=False):

    with engine.begin() as connection:

        # Check whether the database already contains data.
        existing_records = connection.execute(
            text("""
                SELECT
                    (SELECT COUNT(*) FROM customers) +
                    (SELECT COUNT(*) FROM products) +
                    (SELECT COUNT(*) FROM orders) +
                    (SELECT COUNT(*) FROM order_items)
            """)
        ).scalar_one()

        if existing_records > 0:

            if not reset:
                raise RuntimeError(
                    "Database already contains records. "
                    "Use --reset to replace the existing dataset."
                )

            print("Existing records found. Resetting tables...")

            connection.execute(
                text("""
                    TRUNCATE TABLE
                        order_items,
                        orders,
                        products,
                        customers
                    RESTART IDENTITY CASCADE
                """)
            )

        print("Generating customers...")

        customer_ids = []

        # Create 50 customers.
        for index in range(50):

            first_name = rng.choice(FIRST_NAMES)
            last_name = rng.choice(LAST_NAMES)

            name = f"{first_name} {last_name}"
            email = f"customer{index + 1}@example.com"
            region = rng.choice(REGIONS)

            created_at = random_datetime(
                datetime(2024, 1, 1),
                datetime(2024, 12, 31)
            )

            result = connection.execute(
                text("""
                    INSERT INTO customers
                        (name, email, region, created_at)
                    VALUES
                        (:name, :email, :region, :created_at)
                    RETURNING customer_id
                """),
                {
                    "name": name,
                    "email": email,
                    "region": region,
                    "created_at": created_at,
                }
            )

            customer_ids.append(result.scalar_one())

        print("Generating products...")

        product_records = []

        # Create 30 products.
        for name, category, price in PRODUCTS:

            stock_quantity = rng.randint(0, 250)

            result = connection.execute(
                text("""
                    INSERT INTO products
                        (name, category, price, stock_quantity)
                    VALUES
                        (:name, :category, :price, :stock)
                    RETURNING product_id
                """),
                {
                    "name": name,
                    "category": category,
                    "price": money(price),
                    "stock": stock_quantity,
                }
            )

            product_records.append({
                "product_id": result.scalar_one(),
                "price": money(price),
            })

        print("Generating orders and order items...")

        # Generate orders across 2025 and 2026.
        start_date = datetime(2025, 1, 1)
        end_date = datetime(2026, 12, 20)

        total_order_items = 0

        # Create 200 orders.
        for _ in range(200):

            customer_id = rng.choice(customer_ids)

            order_date = random_datetime(
                start_date,
                end_date
            )

            status = rng.choices(
                ORDER_STATUSES,
                weights=STATUS_WEIGHTS,
                k=1
            )[0]

            # Each order contains 1 to 4 different products.
            selected_products = rng.sample(
                product_records,
                k=rng.randint(1, 4)
            )

            order_items = []
            total_amount = Decimal("0.00")

            for product in selected_products:

                quantity = rng.randint(1, 5)
                unit_price = product["price"]

                line_total = unit_price * quantity
                total_amount += line_total

                order_items.append({
                    "product_id": product["product_id"],
                    "quantity": quantity,
                    "unit_price": unit_price,
                })

            # Insert order after calculating its total.
            result = connection.execute(
                text("""
                    INSERT INTO orders
                        (customer_id, order_date, status, total_amount)
                    VALUES
                        (:customer_id, :order_date, :status, :total_amount)
                    RETURNING order_id
                """),
                {
                    "customer_id": customer_id,
                    "order_date": order_date,
                    "status": status,
                    "total_amount": total_amount,
                }
            )

            order_id = result.scalar_one()

            # Insert corresponding order items.
            for item in order_items:

                connection.execute(
                    text("""
                        INSERT INTO order_items
                            (order_id, product_id, quantity, unit_price)
                        VALUES
                            (:order_id, :product_id, :quantity, :unit_price)
                    """),
                    {
                        "order_id": order_id,
                        "product_id": item["product_id"],
                        "quantity": item["quantity"],
                        "unit_price": item["unit_price"],
                    }
                )

                total_order_items += 1

    print("\nDatabase seeding completed successfully!")
    print("------------------------------------------")
    print("Customers:", 50)
    print("Products:", 30)
    print("Orders:", 200)
    print("Order items:", total_order_items)


# --------------------------------------------------
# SCRIPT ENTRY POINT
# --------------------------------------------------

if __name__ == "__main__":

    parser = argparse.ArgumentParser(
        description="Generate synthetic e-commerce database data."
    )

    parser.add_argument(
        "--reset",
        action="store_true",
        help="Replace existing records before seeding."
    )

    args = parser.parse_args()

    try:
        seed_database(reset=args.reset)
    finally:
        engine.dispose()
