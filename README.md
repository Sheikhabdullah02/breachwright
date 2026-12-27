# Breachwright: a web security lab with attacks and fixes

A small web security lab. Two deliberately weak apps are broken into, then fixed, and tests prove that the same attack no longer works.

![The same injected search: the weak page lists every user, the fixed page lists none](injection.png)

| Attack | Weak version | Fixed version |
|---|---|---|
| Guess the password over and over | Unlimited guesses find it | Locked for up to 5 minutes after 5 wrong guesses |
| SQL injection: search for `1 OR 1=1` | Shows every user, including the admin | Shows nothing |

In a Kali Linux lab, the fixed login app logged **23,116 blocked guesses**.

Read the [case study](https://sheikhabdullah-dev.github.io/work/breachwright/).

## Run the proof

```bash
pip install -r requirements.txt
```

```bash
pytest
```

The four tests run each attack against both versions.

## Try it yourself

```bash
python setup_db.py
```

```bash
python vulnerable_lookup.py
```

Open `http://127.0.0.1:5001` and search for `1`, then `1 OR 1=1`. Stop it, start `defended_lookup.py` and try again.

`vulnerable_login.py` and `defended_login.py` work the same way on port 5000.

## Limits

**Never put these apps on the internet.** They accept connections only from your own computer by default. Attack only systems that you own or have permission to test.

The fixes cover these two attacks only. A real login would also hash passwords, use HTTPS, and limit guesses per account, because an attacker can switch IP addresses.
