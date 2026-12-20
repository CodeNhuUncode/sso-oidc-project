"""Generate fresh demo secrets without overwriting an existing .env."""
from pathlib import Path
import os
import secrets

root = Path(__file__).resolve().parents[1]
destination = root / '.env'
keys = ['KEYCLOAK_ADMIN_PASSWORD', 'APP1_CLIENT_SECRET', 'APP2_CLIENT_SECRET',
        'APP1_SESSION_SECRET', 'APP2_SESSION_SECRET', 'APP1_STATE_SECRET', 'APP2_STATE_SECRET']
try:
    with os.fdopen(os.open(destination, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), 'w') as f:
        f.write(''.join(f'{key}={secrets.token_urlsafe(48)}\n' for key in keys))
except FileExistsError:
    print('Existing .env preserved. Check that required variables are present (README).')
else:
    print('Created .env with fresh local demo secrets. Do not commit or share this file.')
