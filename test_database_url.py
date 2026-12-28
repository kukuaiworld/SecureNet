import os
import runpy
import unittest
from pathlib import Path
from unittest.mock import patch

import sqlalchemy


HOST = "ep-test-example-123456-pooler.us-east-2.aws.neon.tech"
BASE = f"postgresql://{HOST}/example?"


def load_validator(hosted):
    config = {"SECURENET_HOSTED": str(int(hosted)),
              "DATABASE_URL": BASE + "sslmode=verify-full"}
    with patch.object(os, "environ", config), patch.object(sqlalchemy, "create_engine"):
        return runpy.run_path(str(Path(__file__).with_name("db.py")))["database_url"]


class DatabaseURLTests(unittest.TestCase):
    def test_pooled_tls(self):
        validate = load_validator(True)
        for mode in ("require", "verify-full"):
            url = validate(BASE + f"sslmode={mode}&channel_binding=require")
            self.assertEqual(url.host, HOST)
            self.assertEqual(url.drivername, "postgresql+psycopg")
            self.assertEqual(dict(url.query), {"sslmode": "verify-full",
                             "sslrootcert": "/etc/ssl/certs/ca-certificates.crt"
                             if Path("/etc/ssl/certs/ca-certificates.crt").is_file() else "system",
                             "channel_binding": "require"})

    def test_reject_unsafe_inputs(self):
        validate = load_validator(True)
        for query in ("", "sslmode=disable", "sslmode=prefer", "sslmode=verify-ca",
                      "sslmode=require&sslmode=verify-full", "sslmode=require&host=other",
                      "sslmode=require&sslrootcert=other"):
            with self.subTest(query=query), self.assertRaises(RuntimeError):
                validate(BASE + query)
        for base in (BASE.replace("-pooler", ""), BASE.replace(HOST, HOST + ".invalid"),
                     BASE.replace(HOST, ""), BASE.replace("postgresql", "mysql")):
            with self.assertRaises(RuntimeError):
                validate(base + "sslmode=require")

    def test_local_unchanged(self):
        self.assertEqual(load_validator(False)(BASE + "sslmode=require").query["sslmode"],
                         "require")
