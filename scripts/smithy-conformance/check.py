# Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""Compare a Smithy model's shapes with a Java library's public API.

Every comparison here is mechanical. Each mismatch becomes a Finding with a
stable id (`<check>:<shape>`) so a deviations file can accept it by id.
The API comes from build-logic's JavaSurface (see conform.py).
"""

import os
import re
import tomllib
from dataclasses import dataclass, field

from model import PRELUDE, Model, name_of, namespace, norm, pascal, short

MAPPINGS = os.path.join(os.path.dirname(os.path.abspath(__file__)), "mappings")
MAP = tomllib.load(open(os.path.join(MAPPINGS, "java.toml"), "rb"))
PRIMITIVE = set(MAP["scalar"]["primitive"])


@dataclass
class Finding:
    check: str
    subject: str
    message: str
    observed: str = ""
    expected: str = ""
    where: str = ""
    # The Java type and member the finding is about, by name. The field names
    # are the ones the commons dashboard reads from every language's findings.json.
    rust_type: str = ""
    rust_member: str = ""
    extra_keys: list = field(default_factory=list)

    @property
    def id(self):
        return f"{self.check}:{self.subject}"


@dataclass
class Review:
    """A question only a reader of the code can settle."""
    kind: str
    subject: str
    question: str
    where: str = ""


@dataclass
class Index:
    """Every public class, enum and interface across the modules under check, by casing-free name."""
    types: dict = field(default_factory=dict)
    interfaces: dict = field(default_factory=dict)
    surfaces: dict = field(default_factory=dict)

    @classmethod
    def build(cls, surfaces):
        ix = cls()
        ix.surfaces = surfaces
        for module, s in surfaces.items():
            for table in ("types", "interfaces"):
                for path, t in s[table].items():
                    getattr(ix, table).setdefault(norm(t["name"]), []).append((module, path, t))
        return ix

    def find(self, table, name, module):
        hits = table.get(norm(name), [])
        return ([h for h in hits if h[0] == module] or hits or [None])[0]

    def by_path(self, path):
        for module, s in self.surfaces.items():
            for table in ("types", "interfaces"):
                if path in s[table]:
                    return (module, path, s[table][path])
        return None


def same_type(observed, expected):
    """Casing-free type match: `EsdkAlgorithmSuiteId` matches the model's `ESDKAlgorithmSuiteId`."""
    key = observed.lower().replace("_", "").replace(" ", "")
    return any(key == e.lower().replace("_", "").replace(" ", "") for e in expected)


def methods(t, name, static=False, nargs=None):
    """Every overload of `name` on `t`. Names match casing-free, so `kmsMrKeyArn` finds `kmsMRKeyArn`."""
    return [m for m in t.get("methods", [])
            if norm(m["name"]) == norm(name) and m["static"] == static
            and (nargs is None or len(m["inputs"]) == nargs)]


def method(t, name, static=False, nargs=None):
    return (methods(t, name, static, nargs) or [None])[0]


def lower_camel(name):
    return name[0].lower() + name[1:]


def norm_doc(s):
    """Javadoc and Smithy docs as plain words: no markup, {@code x} as x, one space between words."""
    s = re.sub(r"\{@\w+\s+([^}]*)\}", r"\1", s)
    s = re.sub(r"<[^>]+>", " ", s)
    return " ".join(s.replace("`", "").split()).strip().lower()


class Checker:
    def __init__(self, model: Model, config, surfaces, module, services):
        self.m = model
        self.module = module
        self.ix = Index.build(surfaces)
        # A rejected entry means "fix the code": the shape is checked as if the entry were absent.
        kept = lambda entries: [e for e in entries if e.get("status") != "rejected"]  # noqa: E731
        self.renames = {r["shape"]: r["java"] for r in kept(config.get("rename", []))}
        self.out_of_scope = {o["shape"] for o in kept(config.get("out_of_scope", []))}
        self.services = services
        self.namespaces = {namespace(s) for s in services}
        self.findings, self.reviews, self.located = [], [], {}
        self.check_docs = config.get("checks", {}).get("docs", True)

    # ---- naming -------------------------------------------------------------

    def java_name(self, sid):
        return self.renames.get(sid, name_of(sid))

    def member_name(self, sid, member):
        return self.renames.get(f"{sid}${member}", member)

    # ---- expected Java types ----------------------------------------------------

    def owned(self, target, boxed=False):
        """Java spellings a value of `target` may take; `boxed` leaves out primitives."""
        k = self.m.kind(target)
        named = set()
        if not target.startswith(PRELUDE) and k != "reference":
            named = {self.java_name(target)}
        if k == "reference":
            return {self.java_name(self.m.reference_target(target))}
        if k in MAP["scalar"]:
            spellings = set(MAP["scalar"][k])
            return (spellings - PRIMITIVE if boxed else spellings) | named
        if k == "list":
            inner = self.owned(self.m.get(target)["member"]["target"], boxed=True)
            return {f.replace("{T}", x) for f in MAP["collection"]["list"] for x in inner} | named
        if k == "map":
            s = self.m.get(target)
            ks = self.owned(s["key"]["target"], boxed=True)
            vs = self.owned(s["value"]["target"], boxed=True)
            return {f.replace("{K}", a).replace("{V}", b) for f in MAP["collection"]["map"]
                    for a in ks for b in vs} | named
        return named

    def expected(self, target, required):
        """What a getter of a member that targets `target` may return.

        A primitive can't be null, so it fits only a required member. An
        optional member may also come back as an Optional.
        """
        if required:
            return self.owned(target)
        boxed = self.owned(target, boxed=True)
        return boxed | {MAP["collection"]["optional"].replace("{T}", b) for b in boxed}

    def setter_args(self, target):
        """What a builder setter for one value of `target` may take."""
        k = self.m.kind(target)
        if k == "list":
            inner = self.owned(self.m.get(target)["member"]["target"], boxed=True)
            unboxed = self.owned(self.m.get(target)["member"]["target"])
            return ({f.replace("{T}", x) for f in MAP["collection"]["list_setter"] for x in inner}
                    | {x + "..." for x in unboxed} | {self.java_name(target)})
        if k == "map":
            s = self.m.get(target)
            ks = self.owned(s["key"]["target"], boxed=True)
            vs = self.owned(s["value"]["target"], boxed=True)
            return ({f.replace("{K}", a).replace("{V}", b) for f in MAP["collection"]["map_setter"]
                     for a in ks for b in vs} | {self.java_name(target)})
        return self.owned(target)

    # ---- helpers ---------------------------------------------------------------

    def add(self, check, sid, message, **kw):
        self.findings.append(Finding(check, short(sid), message, **kw))

    def locate(self, sid, table="types"):
        """The public type for `sid`: the renamed name first, then the model's own name."""
        tab = getattr(self.ix, table)
        own = [h for h in tab.get(norm(self.java_name(sid)), []) if h[0] == self.module]
        if len({h[1] for h in own}) > 1:
            self.add("ambiguous_name", sid, f"several public types are named {self.java_name(sid)}",
                     observed=", ".join(sorted(h[1] for h in own)), rust_type=self.java_name(sid))
        hit = self.ix.find(tab, self.java_name(sid), self.module) or self.ix.find(tab, name_of(sid), self.module)
        if hit:
            self.located[sid] = hit[1]
        return hit

    def follow(self, m):
        """The listed type a method returns, or None."""
        return self.ix.by_path(m["output_path"]) if m and m.get("output_path") else None

    def doc_check(self, sid, docs_text, where, member=None):
        if not self.check_docs:
            return
        want = norm_doc(self.m.docs(sid, member))
        if want and want not in norm_doc(docs_text):
            subject = sid if member is None else f"{sid}${member}"
            self.add("doc_missing", subject, "modeled documentation is not in the Javadoc",
                     expected=self.m.docs(sid, member)[:200], where=where)

    def missing(self, sid):
        self.add("type_missing", sid, f"no public Java type named {self.java_name(sid)}",
                 rust_type=self.java_name(sid))

    # ---- per-shape checks --------------------------------------------------------

    def run(self):
        shapes = self.m.closure(list(self.services), self.out_of_scope)
        owner = self.m.operation_owner()
        folded = self.folded(shapes)
        for sid in sorted(shapes):
            if namespace(sid) not in self.namespaces or sid in folded:
                continue
            k = self.m.kind(sid)
            if k in ("structure", "error"):
                self.structure(sid, k)
            elif k == "union":
                self.union(sid)
            elif k == "enum":
                self.enum(sid)
            elif k == "operation":
                self.operation(sid, owner.get(sid))
            elif k == "resource":
                self.resource(sid)
            elif k == "service":
                self.service(sid)
        return shapes

    def folded(self, shapes):
        """Operation inputs and outputs that have no Java type of their own.

        A @positional one is its single member. The input of an operation
        renamed to `Type::method` is that method's builder, which
        builder_covers checks.
        """
        out = set()
        for sid in shapes:
            if self.m.kind(sid) != "operation":
                continue
            for key in ("input", "output"):
                target = self.m.get(sid).get(key, {}).get("target")
                if target and (self.m.positional_member(target)
                               or (key == "input" and "::" in self.renames.get(sid, ""))):
                    out.add(target)
        return out

    def structure(self, sid, kind):
        hit = self.locate(sid)
        if not hit:
            self.missing(sid)
            return
        _, path, t = hit
        if t["kind"] != "class":
            self.add("wrong_kind", sid, "a Smithy structure should be a Java class",
                     observed=t["kind"], expected="class", where=path)
        self.doc_check(sid, t["docs"], path)
        # An error is an exception: its message comes from Throwable, and it has no builder to check.
        if kind == "error":
            return
        b = method(t, "builder", static=True, nargs=0)
        builder = self.follow(b)
        if not b and self.m.members(sid):
            self.add("builder_missing", sid, f"{path} has no static `builder()`", where=path,
                     rust_type=t["name"], rust_member="builder")
        required = [n for n, mem in self.m.members(sid).items() if PRELUDE + "required" in mem.get("traits", {})]
        if required and any(not c["inputs"] for c in t.get("constructors", [])):
            self.add("default_with_required", sid,
                     f"{path} has a public no-argument constructor but {required[0]} is required", where=path,
                     rust_type=t["name"], rust_member="")
        for fname, _ in t.get("public_fields", []):
            self.add("public_field", f"{sid}${fname}", f"{path}.{fname} is a public field; use a getter",
                     where=path, rust_type=t["name"], rust_member=fname)
        modeled = set()
        for mname, mem in self.m.members(sid).items():
            jname = self.member_name(sid, mname)
            modeled.add(norm(jname))
            msid = f"{sid}${mname}"
            required = PRELUDE + "required" in mem.get("traits", {})
            getter = method(t, jname, nargs=0)
            if getter is None:
                if builder and methods(builder[2], jname, nargs=1):
                    self.add("getter_missing", msid, f"{path} has no `{jname}()` getter", where=path,
                             rust_type=t["name"], rust_member=jname)
                else:
                    self.add("member_missing", msid, f"{path} has no `{jname}` member", where=path,
                             rust_type=t["name"], rust_member=jname)
            else:
                want = self.expected(mem["target"], required)
                if not same_type(getter["output"], want):
                    other = self.expected(mem["target"], not required)
                    check = "member_required" if same_type(getter["output"], other) else "member_type"
                    self.add(check, msid,
                             f"`{jname}` is {'required' if required else 'optional'} "
                             f"and targets {short(mem['target'])}",
                             observed=getter["output"], expected=" | ".join(sorted(want)[:6]), where=path,
                             rust_type=t["name"], rust_member=jname)
            docs = (getter or {}).get("docs", "")
            if builder:
                self.builder_member(sid, mname, mem, builder)
                docs += "\n" + "\n".join(s["docs"] for s in methods(builder[2], jname, nargs=1))
            self.doc_check(sid, docs, path, member=mname)
            c = self.m.constraints(sid, mname)
            if c:
                self.reviews.append(Review("constraint", short(msid),
                                           f"is {c} enforced on `{jname}` (builder, setter or operation)?",
                                           where=path))
        if builder:
            self.extra_setters(sid, builder, modeled, t["name"])

    def extra_setters(self, sid, builder, modeled, type_name):
        """A builder setter for a member the model doesn't have."""
        _, bpath, b = builder
        for m in b.get("methods", []):
            if (not m["static"] and len(m["inputs"]) == 1 and m["output_path"] == bpath
                    and norm(m["name"]) not in modeled):
                self.add("member_extra", f"{sid}${m['name']}",
                         f"{type_name} has a `{m['name']}` member the model lacks", where=bpath,
                         rust_type=b["name"], rust_member=m["name"])
                modeled.add(norm(m["name"]))

    def builder_member(self, sid, mname, mem, builder):
        """The builder's setter `x(value)` for one member; any one overload may take the modeled type."""
        _, bpath, b = builder
        jname = self.member_name(sid, mname)
        msid = f"{sid}${mname}"
        setters = methods(b, jname, nargs=1)
        if not setters:
            self.add("builder_method_missing", f"{msid}#{jname}", f"{b['name']} has no `{jname}`",
                     where=bpath, rust_type=b["name"], rust_member=jname)
            return
        want = self.setter_args(mem["target"])
        if not any(same_type(s["inputs"][0][1], want) for s in setters):
            self.add("setter_type", f"{msid}#{jname}", f"`{jname}` should take {short(mem['target'])} values",
                     observed=", ".join(s["inputs"][0][1] for s in setters),
                     expected=" | ".join(sorted(want)[:6]), where=bpath, rust_type=b["name"], rust_member=jname)

    def union(self, sid):
        """A union is a type with one way to hold each member: a getter, or a subtype named after it."""
        hit = self.locate(sid) or self.locate(sid, "interfaces")
        if not hit:
            self.missing(sid)
            return
        _, path, t = hit
        self.doc_check(sid, t["docs"], path)
        subtypes = {norm(x["name"]): x for s in self.ix.surfaces.values() for table in ("types", "interfaces")
                    for x in s[table].values() if t["name"] in [re.sub(r"<.*", "", y) for y in x["supertypes"]]}
        for mname, mem in self.m.members(sid).items():
            jname = self.member_name(sid, mname)
            msid = f"{sid}${mname}"
            getter = method(t, jname, nargs=0)
            if getter:
                want = self.expected(mem["target"], False)
                if not same_type(getter["output"], want):
                    self.add("variant_type", msid, f"`{jname}` should carry one {short(mem['target'])}",
                             observed=getter["output"], expected=" | ".join(sorted(want)[:6]), where=path,
                             rust_type=t["name"], rust_member=jname)
            elif not ({norm(pascal(mname)), norm(self.java_name(mem["target"]))} & set(subtypes)):
                self.add("variant_missing", msid, f"{path} has no `{jname}()` and no subtype for it", where=path,
                         rust_type=t["name"], rust_member=jname)

    def enum(self, sid):
        hit = self.locate(sid)
        if not hit:
            self.missing(sid)
            return
        _, path, t = hit
        if t["kind"] != "enum":
            self.add("wrong_kind", sid, "a Smithy enum should be a Java enum",
                     observed=t["kind"], expected="enum", where=path)
            return
        self.doc_check(sid, t["docs"], path)
        constants = {norm(c["name"]): c["name"] for c in t["constants"]}
        want = {}
        for val in self.m.enum_values(sid):
            jname = self.renames.get(f"{sid}${val}", val)
            want[norm(jname)] = jname
            if norm(jname) not in constants:
                self.add("variant_missing", f"{sid}${val}", f"{path} has no `{jname}` constant", where=path,
                         rust_type=t["name"], rust_member=jname)
        for n, c in constants.items():
            if n not in want:
                self.add("variant_extra", f"{sid}${c}", f"{path} has a `{c}` constant the model lacks", where=path,
                         rust_type=t["name"], rust_member=c)
        self.reviews.append(Review("enum_values", short(sid),
                                   "do the constants' string forms match the modeled enum values exactly?",
                                   where=path))

    def op_io(self, sid, key):
        target = self.m.get(sid).get(key, {}).get("target")
        if not target or target == PRELUDE + "Unit":
            return None
        return self.m.positional_member(target) or target

    def operation(self, sid, owner):
        if owner is None:
            return
        jname = self.renames.get(sid, lower_camel(name_of(sid)))
        inp, outp = self.op_io(sid, "input"), self.op_io(sid, "output")
        if self.m.kind(owner) == "resource":
            ih = self.ix.find(self.ix.interfaces, self.java_name(owner), self.module)
            if not ih:
                return  # resource() reports the missing interface
            _, path, it = ih
            m = method(it, jname)
            if not m:
                self.add("operation_missing", sid, f"{it['name']} has no `{jname}`", where=path,
                         rust_type=it["name"], rust_member=jname)
                return
            self.signature(sid, m, inp, outp, path)
            return
        # An operation the Java API makes as `Type::method`, such as a keyring's static builder().
        if "::" in jname:
            tname, mname = jname.split("::", 1)
            th = self.ix.find(self.ix.types, tname, self.module)
            m = th and method(th[2], mname, static=True)
            if not m:
                self.add("operation_missing", sid, f"no static `{jname}`", rust_type=tname, rust_member=mname)
                return
            built = self.follow(m)
            if built and inp and self.m.kind(inp) == "structure":
                self.builder_covers(sid, inp, built)
            return
        ch = self.ix.find(self.ix.types, self.java_name(owner), self.module)
        if not ch:
            return  # service() reports the missing client
        _, path, client = ch
        m = method(client, jname)
        if not m:
            self.add("operation_missing", sid, f"{path} has no `{jname}()`", where=path,
                     rust_type=client["name"], rust_member=jname)
            return
        self.signature(sid, m, inp, outp, path)

    def builder_covers(self, op, inp, builder):
        _, bpath, b = builder
        modeled = set()
        for mname, mem in self.m.members(inp).items():
            jname = self.member_name(inp, mname)
            modeled.add(norm(jname))
            if not methods(b, jname, nargs=1):
                self.add("operation_input_missing", f"{inp}${mname}",
                         f"{b['name']} has no `{jname}` for {short(op)}", where=bpath,
                         rust_type=b["name"], rust_member=jname)
            else:
                self.builder_member(inp, mname, mem, builder)
        self.extra_setters(inp, builder, modeled, b["name"])

    def signature(self, sid, m, inp, outp, path):
        if inp is not None:
            want = self.owned(inp)
            got = [t for _, t in m["inputs"]]
            if len(got) != 1 or not same_type(got[0], want):
                self.add("operation_input", sid, f"`{m['name']}` should take one {short(inp)}",
                         observed=", ".join(got), expected=" | ".join(sorted(want)), where=path,
                         rust_member=m["name"], rust_type=path.split(".")[-1])
        want = self.owned(outp) if outp is not None else {"void"}
        if not same_type(m["output"], want):
            self.add("operation_output", sid, f"`{m['name']}` should return {short(outp) if outp else 'nothing'}",
                     observed=m["output"], expected=" | ".join(sorted(want)), where=path,
                     rust_member=m["name"], rust_type=path.split(".")[-1])

    def resource(self, sid):
        """A resource is an interface that callers hold and may implement."""
        if not self.ix.find(self.ix.interfaces, self.java_name(sid), self.module):
            self.add("interface_missing", sid, f"no public interface named {self.java_name(sid)}",
                     rust_type=self.java_name(sid))

    def service(self, sid):
        client = self.java_name(sid)
        if not self.ix.find(self.ix.types, client, self.module):
            self.add("client_missing", sid, f"no public client class named {client}", rust_type=client)
        cfg = self.m.traits(sid).get("aws.polymorph#localService", {}).get("config")
        if not cfg:
            return
        ch = self.ix.find(self.ix.types, self.java_name(cfg), self.module)
        if not ch:
            self.add("config_missing", sid, f"no public config class named {self.java_name(cfg)}",
                     rust_type=self.java_name(cfg))
            return
        self.structure(cfg, "structure")
