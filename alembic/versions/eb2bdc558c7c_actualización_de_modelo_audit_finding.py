"""Actualización de modelo audit finding

Revision ID: eb2bdc558c7c
Revises: de7b6a13a7cf
Create Date: 2025-12-15 18:22:31.782033

"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision: str = 'eb2bdc558c7c'
down_revision: Union[str, Sequence[str], None] = 'de7b6a13a7cf'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    """Upgrade schema."""
    pass


def downgrade() -> None:
    """Downgrade schema."""
    pass
