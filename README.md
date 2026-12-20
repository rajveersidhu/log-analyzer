# SSH Log Analyzer

[Open the SSH Log Analyzer](https://rajveersidhu.github.io/log-analyzer/) to review successful and failed OpenSSH sign-ins by source IP.

1. Open a UTF-8 log up to 10 MiB, paste log lines, or load the included sample.
2. Search by IP or account and filter by authentication method. A source is flagged when the matching entries contain at least five failures by default. The flag threshold is adjustable.
3. Select a source to see its accounts and the last 24 matching entries in file order. Export a CSV summary of all sources matching the current filters.

The browser processes log contents in a local worker. Opening a file or pasting text sends no log contents to a server. The analyzer recognizes standard `Accepted` and `Failed` authentication lines from `sshd` and `sshd-session`, including IPv4 and IPv6 addresses. It counts other lines as unrecognized.

## Run the web app locally

From the repository root, run the following command and open [localhost port 8000](http://127.0.0.1:8000/).

```sh
python3 -m http.server 8000 --bind 127.0.0.1 --directory docs
```

The web app uses browser modules and a worker. It has no package installation or build step.

## Run the command-line analyzer

Use Node.js 20 or newer. The browser and CLI share the same analyzer, and the CLI uses the included sample when you omit the file.

```sh
node cli.mjs
node cli.mjs /path/to/auth.log --method password --threshold 5
node cli.mjs /path/to/auth.log --query ci-runner --format json
node cli.mjs /path/to/auth.log --format csv > findings.csv
node --test analysis.test.mjs
```

Earlier Python and Flask entry points remain in the repository for existing users.
