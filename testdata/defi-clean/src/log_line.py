import logging


# Fixture look-alike: adjacent interpolations in a log line, with no hash or signature in this file.
def log_transfer(chain, recipient, amount):
    logging.info(f"{chain}{recipient}{amount}")
