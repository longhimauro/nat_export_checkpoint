cat <<EOF > README.md
# nat_export_checkpoint

Export NAT rules from Check Point Management API.

## Features
- Manual NAT + Automatic Object NAT
- Object UID resolution to Name + IP/CIDR
- Hide / Static NAT detection
- CSV and Excel export
- MDM support
- Credentials via .env

## Requirements
- Python 3.8+
- requests
- python-dotenv (optional)
- openpyxl (optional, for Excel)

## Usage
\`\`\`bash
python3 nat_export_checkpoint.py
\`\`\`

## Configuration
See \`.env.example\`
EOF
