import re
USER = re.compile(r"ngm_[a-z][a-z0-9_]{1,23}")
HASH = re.compile(r"\$2b\$12\$[./A-Za-z0-9]{53}")
