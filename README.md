# SSH Log Analyzer

[Open the standalone Log Analyzer](https://rajveersidhu.github.io/log-analyzer/).

Review failed OpenSSH password logins grouped by source IP. Load the sample, paste a log, or open a UTF-8 text file. Adjust the flag threshold, inspect the original matching lines, and export the findings to CSV. The browser analyzes input locally. The tool flags repeated failures for review and never blocks a source.

## Run independently

Serve the web app with `python3 -m http.server 8000 --bind 127.0.0.1 --directory docs` and open `http://127.0.0.1:8000/`. There is no build or backend.

The standard-library CLI works with Python 3.9 or later.

```sh
python3 parser.py
python3 parser.py path/to/auth.log --threshold 5
python3 parser.py path/to/auth.log --csv > findings.csv
```

The CLI uses the included sample when no file is provided. Set `SSH_LOG_FILE` to choose a default. It supports IPv4 and IPv6 and recognizes the OpenSSH `sshd` and `sshd-session` password-failure formats.

The optional local Flask viewer reads the same log. Install the dependencies from `requirements.txt` to use it, then run `python3 app.py`.
