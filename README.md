# Beeper Spam Be Gone

Review suspicious Beeper threads, archive spam with one click, and teach the scorer what you want to keep. Free and open source under the MIT License.

![Demo showing a thread review, spam vote, and undo using fictional chats](docs/demo.gif)

## Quick start

Requires Python 3.11+ and a running [Beeper API](https://developers.beeper.com/desktop-api-reference/). There are no Python dependencies to install.

```sh
git clone https://github.com/grichardson36/beeper-spam-be-gone.git
cd beeper-spam-be-gone
export BEEPER_TOKEN_FILE=/path/to/beeper-token
python3 app.py
```

Open [127.0.0.1:8768](http://127.0.0.1:8768). In your terminal, use `$env:BEEPER_TOKEN_FILE = 'C:\path\to\token'` and `python app.py`. You can also supply the token via `BEEPER_TOKEN` or `BEEPER_ACCESS_TOKEN`.

For a Beeper API on a different port, set `BEEPER_URL` to its base URL and use `BEEPER_HEADLESS=1` if it has no desktop window. The review app listens on loopback. If it runs on another machine, forward the port over SSH with `ssh -N -L 8768:127.0.0.1:8768 user@host` and open the same local URL.

## Scan frequency

The dashboard checks for new activity every 90 seconds by default. Use **Check for messages** to choose a different interval. To enable **On new messages**, install the optional WebSocket client using the same Python environment as the app:

```sh
python -m pip install "websockets>=15,<17"
```

Restart the app, then select **On new messages**. It uses Beeper's experimental WebSocket feed and checks for changes every minute while in that mode, including when the feed is unavailable.

## Review and train

Choose an activity window, scan the last three messages, and use **Spam** to archive or **Keep** to restore an archived chat. **Ctrl+Z** or **Undo** reverses the last vote and its archive change. **Unvoted for training** lets you label older examples from both classes.

The stack is Python's standard-library HTTP server, plain HTML/CSS/JavaScript, and the Beeper API. The scorer starts with local signals such as contact matches, replies, and solicitation patterns, then adjusts using your votes. If you set `TYPESAFE_API_KEY`, TypeSafe Jev can help score borderline threads using structured signals and examples. Message text stays with the app and your browser.

Votes are stored in `data/votes.json` by default. Set `SPAM_STATE_DIR` to keep private state elsewhere. You can optionally put a `confirmed-spam.json` file with an array of known spam names or numbers in that directory. The default data directory is ignored by Git. Run the review app as a single-user service and keep its loopback port private.

## Credits

Created for and shaped by [Grant Anderson](https://github.com/grichardson36). Thanks to [Beeper](https://www.beeper.com/), [TypeSafe](https://docs.typesafe.ai/), and [Simple Icons](https://simpleicons.org/). Platform marks belong to their respective owners.
