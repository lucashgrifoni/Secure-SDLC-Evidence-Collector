# Bandit captures

Written by Bandit 1.9.4 on 2026-12-24, content unchanged. The collector does not
read this format. The files are here because a `results` list at the top of a JSON
file is also what OSV-Scanner writes.

```sh
bandit -q -r app -f json -o bandit.json
bandit -q -r clean -f json -o bandit-clean.json
```

The first command exited 1 with two findings, the second exited 0 with none.

`app/run.py`:

```python
import subprocess


def listing(path):
    return subprocess.call("ls " + path, shell=True)
```

`clean/sums.py`:

```python
def add(a, b):
    return a + b
```
