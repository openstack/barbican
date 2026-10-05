# Copyright 2026 OpenStack Foundation
#
#    Licensed under the Apache License, Version 2.0 (the "License"); you may
#    not use this file except in compliance with the License. You may obtain
#    a copy of the License at
#
#         http://www.apache.org/licenses/LICENSE-2.0
#
#    Unless required by applicable law or agreed to in writing, software
#    distributed under the License is distributed on an "AS IS" BASIS, WITHOUT
#    WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied. See the
#    License for the specific language governing permissions and limitations
#    under the License.
#

"""Add PQC container types (ec, mldsa, mlkem) to container_types enum

Adds 'ec' (which was missing despite EC key generation being supported),
'mldsa' (ML-DSA / FIPS 204), and 'mlkem' (ML-KEM / FIPS 203) to the
containers.type enum so that asymmetric key orders using these algorithms
can create containers in MySQL and PostgreSQL deployments.

Revision ID: a9b3c4d5e6f7
Revises: c3a91f0b7d12
Create Date: 2026-10-05 14:00:00.000000

"""

# revision identifiers, used by Alembic.
revision = 'a9b3c4d5e6f7'
down_revision = 'c3a91f0b7d12'

from alembic import op
import sqlalchemy as sa


_NEW_VALUES = ('ec', 'mldsa', 'mlkem')
_ALL_VALUES = ('generic', 'rsa', 'dsa', 'certificate', 'ec', 'mldsa', 'mlkem')


def upgrade():
    bind = op.get_bind()
    dialect = bind.dialect.name

    if dialect == 'mysql':
        # MySQL requires MODIFY COLUMN to expand an ENUM.
        op.execute(
            "ALTER TABLE containers MODIFY COLUMN type "
            "ENUM('generic', 'rsa', 'dsa', 'certificate', "
            "'ec', 'mldsa', 'mlkem')"
        )
    elif dialect == 'postgresql':
        # PostgreSQL named types can grow with ADD VALUE IF NOT EXISTS.
        for value in _NEW_VALUES:
            op.execute(
                f"ALTER TYPE container_types ADD VALUE IF NOT EXISTS '{value}'"
            )
    else:
        # SQLite and others: recreate the table to update the column.
        with op.batch_alter_table('containers') as batch_op:
            batch_op.alter_column(
                'type',
                existing_type=sa.Enum(
                    'generic', 'rsa', 'dsa', 'certificate',
                    name='container_types'),
                type_=sa.Enum(*_ALL_VALUES, name='container_types'),
                existing_nullable=True,
            )
