"""Actualización de modelo audit finding

Revision ID: de7b6a13a7cf
Revises: 78030a17ab3d
Create Date: 2025-12-15 18:18:22.849167

"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision: str = 'de7b6a13a7cf'
down_revision: Union[str, Sequence[str], None] = '78030a17ab3d'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    """Upgrade schema."""
    pass


def downgrade() -> None:
    """Downgrade schema."""
    pass
