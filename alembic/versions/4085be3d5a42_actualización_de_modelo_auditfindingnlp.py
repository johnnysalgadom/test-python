"""Actualización de modelo AuditFindingNLP

Revision ID: 4085be3d5a42
Revises: 3956335c0a66
Create Date: 2025-12-16 15:36:13.760591

"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision: str = '4085be3d5a42'
down_revision: Union[str, Sequence[str], None] = '3956335c0a66'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    """Upgrade schema."""
    pass


def downgrade() -> None:
    """Downgrade schema."""
    pass
