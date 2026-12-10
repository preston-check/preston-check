import logging

log = logging.getLogger(__name__)


def store(doc_path, ssn):
    log.info("stored id document at %s", doc_path)
    print(f"ssn={ssn}")
