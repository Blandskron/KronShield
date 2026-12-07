from kronshield.infra.db import Base, engine
from kronshield.infra.models import FindingORM  # noqa: F401 - registers ORM metadata before create_all

# -----------------------------------------------------------------------------
# Initializes the database schema by creating all declared tables.
# This should be run once during setup or migration to ensure schema exists.
# -----------------------------------------------------------------------------


Base.metadata.create_all(bind=engine)
