"""
The 'firewall' package.

It holds all the building blocks of the Linux Firewall Manager:

    exceptions.py    - our own error types
    validators.py    - checks that user input is safe and correct
    logger.py        - writes the activity log
    base.py          - the "contract" every firewall backend must follow
    ufw_backend.py   - talks to the REAL UFW firewall
    demo_backend.py  - a SAFE, simulated firewall for demos and tests
    manager.py       - the business logic (validation + rules + logging)
    cli.py           - the text menu the user interacts with
"""
