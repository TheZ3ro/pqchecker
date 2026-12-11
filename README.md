# pqchecker
Check if local SSH/PGP/age key are PQ-safe

## Usage

```
python ./pqchecker.py
python ./pqchecker.py [location|file]
```

The script search for weak keys in common locations:
- SSH: `~/.ssh`, `$USERPROFILE/.ssh`
- GPG: `~/.gnupg`, `$GNUPGHOME`, `%APPDATA%/gnupg`
- OpenPGP in Thunderbird: `~/.thunderbird`, `~/Library/Thunderbird`, `%APPDATA%/Thunderbird`
- age: `~/.config/age/keys.txt`, `%APPDATA%/age/keys.txt`

It can also be pointer to a specific location or file provided as a first argument.

The script checks which algorithm is used and reports if deemed safe-ish in a PQ/Post-AI world.
All ECC algorithms are flagged as weak, RSA<=2048 flagged as weak.

Do not blindly trust the output of this script.
