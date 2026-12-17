#!/usr/bin/env python3
# Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""Tests for check.py.

Run: python3 scripts/smithy-conformance/test_check.py

A small Smithy JSON AST and a hand-written JavaSurface listing go through the
Checker. Each test starts from a keyring whose Java API matches the model, then
breaks one thing and expects the one finding that names it.
"""

import copy
import json
import os
import tempfile
import unittest

from check import Checker
from model import Model

NS = "test.keyrings#"
MODEL = {"smithy": "2.0", "shapes": {
    NS + "Keyrings": {"type": "service", "operations": [{"target": NS + "CreateRawAesKeyring"}],
                      "traits": {"aws.polymorph#localService": {}}},
    NS + "CreateRawAesKeyring": {"type": "operation", "input": {"target": NS + "CreateRawAesKeyringInput"},
                                 "output": {"target": NS + "CreateKeyringOutput"}},
    NS + "CreateRawAesKeyringInput": {"type": "structure", "members": {
        "keyName": {"target": "smithy.api#String", "traits": {"smithy.api#required": {}}},
        "keyNames": {"target": NS + "Names"}}},
    NS + "Names": {"type": "list", "member": {"target": "smithy.api#String"}},
    NS + "CreateKeyringOutput": {"type": "structure", "members": {"keyring": {"target": NS + "KeyringReference"}},
                                 "traits": {"aws.polymorph#positional": {}}},
    NS + "KeyringReference": {"type": "structure", "members": {},
                              "traits": {"aws.polymorph#reference": {"resource": NS + "Keyring"}}},
    NS + "Keyring": {"type": "resource"},
    NS + "Limits": {"type": "structure", "members": {"maxKeys": {"target": "smithy.api#Integer"}}},
}}
# Limits is reachable only from this operation's input.
MODEL["shapes"][NS + "CreateRawAesKeyringInput"]["members"]["limits"] = {"target": NS + "Limits"}

PKG = "software.amazon.test."


def m(name, inputs=(), output="void", static=False, output_path=None):
    return {"name": name, "static": static, "inputs": [list(i) for i in inputs], "output": output,
            "output_path": output_path, "varargs": False, "docs": "", "span": None}


def cls(name, methods, kind="class"):
    return {"name": name, "paths": [PKG + name], "kind": kind, "docs": "", "span": None, "supertypes": [],
            "methods": methods, "constructors": [], "public_fields": [], "field_spans": {}, "constants": []}


BUILDER = PKG + "RawAesKeyring.Builder"
LIMITS_BUILDER = PKG + "Limits.Builder"
SURFACE = {"module": "m", "language": "java", "interfaces": {PKG + "Keyring": cls("Keyring", [], "interface")},
           "types": {
               PKG + "RawAesKeyring": cls("RawAesKeyring", [
                   m("builder", output="RawAesKeyring.Builder", static=True, output_path=BUILDER)]),
               BUILDER: cls("Builder", [
                   m("keyName", [("v", "String")], "RawAesKeyring.Builder", output_path=BUILDER),
                   m("keyNames", [("v", "Collection<String>")], "RawAesKeyring.Builder", output_path=BUILDER),
                   m("limits", [("v", "Limits")], "RawAesKeyring.Builder", output_path=BUILDER),
                   m("build", output="RawAesKeyring", output_path=PKG + "RawAesKeyring")]),
               PKG + "Limits": cls("Limits", [
                   m("builder", output="Limits.Builder", static=True, output_path=LIMITS_BUILDER),
                   m("maxKeys", output="Integer", output_path="java.lang.Integer")]),
               LIMITS_BUILDER: cls("Builder", [
                   m("maxKeys", [("v", "int")], "Limits.Builder", output_path=LIMITS_BUILDER)]),
           }}
CONFIG = {"rename": [{"shape": NS + "CreateRawAesKeyring", "java": "RawAesKeyring::builder", "reason": "r"}]}


class CheckTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        path = os.path.join(tempfile.mkdtemp(), "model.json")
        with open(path, "w") as f:
            json.dump(MODEL, f)
        cls.path = path

    def findings(self, edit=None):
        surface = copy.deepcopy(SURFACE)
        if edit:
            edit(surface["types"])
        c = Checker(Model(self.path), CONFIG, {"m": surface}, "m", [NS + "Keyrings"])
        c.run()
        return sorted(f.id for f in c.findings)

    def test_matching_api_has_only_the_missing_client(self):
        # The input folds into the builder and the positional output into the Keyring,
        # so neither is reported as a missing type.
        self.assertEqual(self.findings(), ["client_missing:keyrings#Keyrings"])

    def test_builder_without_a_setter(self):
        def drop(types):
            types[BUILDER]["methods"] = [x for x in types[BUILDER]["methods"] if x["name"] != "keyName"]
        self.assertIn("operation_input_missing:keyrings#CreateRawAesKeyringInput$keyName", self.findings(drop))

    def test_setter_of_the_wrong_type(self):
        def retype(types):
            types[BUILDER]["methods"][0]["inputs"] = [["v", "byte[]"]]
        self.assertIn("setter_type:keyrings#CreateRawAesKeyringInput$keyName#keyName", self.findings(retype))

    def test_setter_the_model_lacks(self):
        def add(types):
            types[BUILDER]["methods"].append(m("region", [("v", "String")], "RawAesKeyring.Builder",
                                               output_path=BUILDER))
        self.assertIn("member_extra:keyrings#CreateRawAesKeyringInput$region", self.findings(add))

    def test_optional_member_with_a_primitive_getter(self):
        def unbox(types):
            types[PKG + "Limits"]["methods"][1]["output"] = "int"
        self.assertIn("member_required:keyrings#Limits$maxKeys", self.findings(unbox))

    def test_missing_interface(self):
        surface = copy.deepcopy(SURFACE)
        surface["interfaces"] = {}
        c = Checker(Model(self.path), CONFIG, {"m": surface}, "m", [NS + "Keyrings"])
        c.run()
        self.assertIn("interface_missing:keyrings#Keyring", [f.id for f in c.findings])


if __name__ == "__main__":
    unittest.main()
