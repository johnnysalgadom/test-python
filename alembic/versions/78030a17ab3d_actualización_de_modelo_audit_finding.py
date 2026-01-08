"""Actualización de modelo audit finding

Revision ID: 78030a17ab3d
Revises: 77adfc21b609
Create Date: 2025-12-15 17:57:12.859340

"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision: str = '78030a17ab3d'
down_revision: Union[str, Sequence[str], None] = '77adfc21b609'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    """Upgrade schema."""
    pass


def downgrade() -> None:
    """Downgrade schema."""
    pass
