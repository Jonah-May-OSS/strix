import argparse
from typing import NoReturn

class CloudArgumentParser(argparse.ArgumentParser):
    def error(self, message: str) -> NoReturn: ...
