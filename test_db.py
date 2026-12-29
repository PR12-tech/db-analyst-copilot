
from sqlalchemy import create_engine, text

# PostgreSQL connection URL
DATABASE_URL = (
    "postgresql+psycopg://"
    "analyst_user:local_dev_password"
    "@localhost:5433/db_analyst"
)

# Create SQLAlchemy engine
engine = create_engine(DATABASE_URL)

try:
    # Establish database connection
    with engine.connect() as connection:

        # Execute an SQL query
        result = connection.execute(
            text("SELECT current_database(), current_user")
        )

        # Read the returned row
        database, user = result.fetchone()

        print("Database connection successful!")
        print("Database:", database)
        print("User:", user)

except Exception as error:
    print("Database connection failed!")
    print("Error:", error)

finally:
    # Release database resources
    engine.dispose()
