"""The persistent handler of /services/adversarial/settings. See adversarial_broker.py."""

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import adversarial_broker  # noqa: E402

try:
    from splunk.persistconn.application import PersistentServerConnectionApplication
except ImportError:  # The tests run outside Splunk.
    PersistentServerConnectionApplication = object


class SettingsHandler(PersistentServerConnectionApplication):
    def __init__(self, command_line=None, command_arg=None):
        if PersistentServerConnectionApplication is not object:
            super().__init__()

    def handle(self, in_string):
        return adversarial_broker.respond(in_string, adversarial_broker.handle_settings)
