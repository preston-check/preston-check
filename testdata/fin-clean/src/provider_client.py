import requests


def create_transfer(amount, beneficiary):
    # Outbound call: the service sends its own key to the provider.
    headers = {"x-api-key": PROVIDER_KEY}
    return requests.post(PROVIDER_URL + "/transfers", json={"amount": amount, "to": beneficiary}, headers=headers)
