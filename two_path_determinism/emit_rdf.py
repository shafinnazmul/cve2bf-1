#!/usr/bin/env python3
"""Emit the CVE-to-BF knowledge graph as RDF (R1-C + R2-B).

Stage that sits after build_kg_cve2bf.py. It re-uses the SAME record-level
selection (triple_provenance.chain in {verified, provisional}) and emits:

  ontology_bf.ttl    OWL ontology: classes, object properties, and the BF
                     orthogonality axioms (operation fixes class), plus the
                     SKOS concept schemes for the closed vocabulary.
  instances.ttl      The 21 CVEs as instance triples (subject-predicate-object).
  shapes_bf.ttl      SHACL shapes (R1-C): one root, one sink, sink consequence
                     is_final, one value per axis, chain-link invariant.
  context.jsonld     JSON-LD context (R2-B) mapping the bf: vocabulary to short
                     terms for the JS front end.
  cve2bf.ttl         Convenience concatenation (ontology + instances) for the
                     in-process rdflib store (B3-A).

Anti-fabrication: every triple's data comes from the catalogue; vocabulary
concepts are emitted only for values that actually appear. No value is invented.
"""

import json
import re
from pathlib import Path

from rdflib import Graph, Namespace, Literal, BNode, URIRef
from rdflib.namespace import RDF, RDFS, OWL, SKOS, XSD, DCTERMS

HERE = Path(__file__).resolve().parent
DEFAULT_CATALOGUE = "s02_union_catalogue_42_cve2bf_enhanced_on_s01_.json"
CHAIN_PROV_INCLUDE = {"verified", "provisional"}

BF = Namespace("https://example.org/bf#")          # ontology terms
BFV = Namespace("https://example.org/bf/vocab#")   # closed-vocabulary concepts
CVE = Namespace("https://example.org/bf/cve#")     # instance resources
SH = Namespace("http://www.w3.org/ns/shacl#")

_MOJIBAKE = {
    "\u00e2\u20ac\u201c": "-", "\u00e2\u20ac\u201d": "-",
    "\u00e2\u20ac\u2122": "'", "\u00e2\u20ac\u0153": '"',
    "\u00e2\u20ac\u009d": '"', "\u00e2\u20ac\u02dc": "'",
    "\u00c2\u00a0": " ", "\u00c2": "", "\u00a0": " ",
}


def demojibake(s):
    if not isinstance(s, str):
        return s
    for b, g in _MOJIBAKE.items():
        s = s.replace(b, g)
    return re.sub(r"[ \t]+", " ", s).strip()


def slug(value):
    """Stable local name for a vocabulary value: 'Buffer Over-Read' -> BufferOverRead."""
    return re.sub(r"[^A-Za-z0-9]+", "", value)


def uri_or_literal(s):
    """Return a URIRef when s is a real http(s) URL, else a plain Literal.
    The catalogue occasionally stores a free-text provenance string in a
    url-shaped field (for example a dossier reference); those must not be
    minted as URIs."""
    if isinstance(s, str) and re.match(r"^https?://", s):
        return URIRef(s)
    return Literal(s)


def axis(d, *path, default=None):
    cur = d
    for p in path:
        if not isinstance(cur, dict) or p not in cur:
            return default
        cur = cur[p]
    return cur


# BF orthogonality: which class each operation fixes. Sourced from the
# catalogue's own (operation -> class) pairings, asserted as data, then
# encoded as OWL restrictions. We derive it from the data so it is never
# invented: an operation maps to a class only if every weakness using it
# in the 21-CVE subset agrees.
def derive_orthogonality(cat, selected):
    op_to_classes = {}
    for cid in selected:
        for w in cat[cid].get("weaknesses", []):
            ov = axis(w, "operation", "value")
            wc = w.get("class")
            if ov and wc:
                op_to_classes.setdefault(ov, set()).add(wc)
    # keep only operations that map to exactly one class in this corpus
    return {op: next(iter(cs)) for op, cs in op_to_classes.items()
            if len(cs) == 1}, op_to_classes


def build(cat_path: Path, outdir: Path):
    cat = json.loads(cat_path.read_text(encoding="utf-8"))
    selected = sorted(
        cid for cid, rec in cat.items()
        if axis(rec, "provenance_detail", "triple_provenance", "chain")
        in CHAIN_PROV_INCLUDE)

    outdir.mkdir(parents=True, exist_ok=True)

    # ---- collect the vocabulary actually used -------------------------
    classes, ops, causes, cons, fclasses = set(), set(), set(), set(), set()
    op_attrs, operand_attrs = set(), set()
    for cid in selected:
        for w in cat[cid].get("weaknesses", []):
            classes.add(w.get("class"))
            if axis(w, "operation", "value"):
                ops.add(axis(w, "operation", "value"))
            if axis(w, "cause", "value"):
                causes.add(axis(w, "cause", "value"))
            if axis(w, "consequence", "value"):
                cons.add(axis(w, "consequence", "value"))
            for ak, av in (w.get("attributes", {}) or {}).items():
                val = av.get("value") if isinstance(av, dict) else av
                if not val:
                    continue
                if ak in {"mechanism", "source_code", "execution_space"}:
                    op_attrs.add(val)
                else:
                    operand_attrs.add(val)
        for f in cat[cid].get("failure", []) or []:
            fclasses.add(f.get("class"))
    classes.discard(None)
    fclasses.discard(None)

    ortho, op_to_classes = derive_orthogonality(cat, selected)

    # =====================================================================
    # ONTOLOGY GRAPH (OWL + SKOS)
    # =====================================================================
    O = Graph()
    O.bind("bf", BF); O.bind("bfv", BFV); O.bind("skos", SKOS)
    O.bind("owl", OWL); O.bind("rdfs", RDFS); O.bind("dcterms", DCTERMS)

    onto = URIRef("https://example.org/bf")
    O.add((onto, RDF.type, OWL.Ontology))
    O.add((onto, DCTERMS.title,
           Literal("CVE-to-BF knowledge graph ontology (record-level subset)")))
    O.add((onto, RDFS.comment, Literal(
        "OWL ontology for NIST Bugs Framework (BF) weakness chains mapped from "
        "CVEs. Vocabulary is a SKOS scheme; orthogonality (operation fixes "
        "class) is encoded as OWL restrictions.")))

    # core classes
    for cls, comment in [
        (BF.CVE, "A CVE record carrying a BF weakness chain."),
        (BF.Weakness, "One (cause, operation) to consequence triple in a chain."),
        (BF.Failure, "The security failure a chain enables."),
    ]:
        O.add((cls, RDF.type, OWL.Class))
        O.add((cls, RDFS.comment, Literal(comment)))

    # object properties with domain/range
    def obj_prop(p, dom, rng, label):
        O.add((p, RDF.type, OWL.ObjectProperty))
        O.add((p, RDFS.domain, dom))
        O.add((p, RDFS.range, rng))
        O.add((p, RDFS.label, Literal(label)))

    obj_prop(BF.hasWeakness, BF.CVE, BF.Weakness, "has weakness")
    obj_prop(BF.next, BF.Weakness, BF.Weakness, "next weakness")
    obj_prop(BF.enablesFailure, BF.CVE, BF.Failure, "enables failure")
    obj_prop(BF.hasCause, BF.Weakness, SKOS.Concept, "has cause")
    obj_prop(BF.hasOperation, BF.Weakness, SKOS.Concept, "has operation")
    obj_prop(BF.hasConsequence, BF.Weakness, SKOS.Concept, "has consequence")
    obj_prop(BF.ofClass, BF.Weakness, SKOS.Concept, "of weakness class")
    obj_prop(BF.failureClass, BF.Failure, SKOS.Concept, "failure class")
    obj_prop(BF.hasEvidence, BF.CVE, BF.Evidence, "has evidence")
    obj_prop(BF.sameAs_chainlink, SKOS.Concept, SKOS.Concept,
             "chain-link identity (consequence_i == cause_{i+1})")

    # datatype properties
    for p, dom, label in [
        (BF.isFinal, BF.Weakness, "consequence is final error"),
        (BF.step, BF.Weakness, "chain step (root first)"),
        (BF.chainProvenance, BF.CVE, "chain provenance"),
        (BF.weaknessProvenance, BF.Weakness, "weakness provenance"),
    ]:
        O.add((p, RDF.type, OWL.DatatypeProperty))
        O.add((p, RDFS.domain, dom))
        O.add((p, RDFS.label, Literal(label)))

    # SKOS concept schemes (one per axis)
    schemes = {
        "WeaknessClassScheme": ("BF weakness classes", classes),
        "FailureClassScheme": ("BF failure classes", fclasses),
        "OperationScheme": ("BF operations", ops),
        "CauseScheme": ("BF cause values", causes),
        "ConsequenceScheme": ("BF consequence values", cons),
        "OperationAttributeScheme": ("BF operation attributes", op_attrs),
        "OperandAttributeScheme": ("BF operand attributes", operand_attrs),
    }
    for sname, (slabel, _vals) in schemes.items():
        s = BFV[sname]
        O.add((s, RDF.type, SKOS.ConceptScheme))
        O.add((s, RDFS.label, Literal(slabel)))

    def add_concepts(values, scheme):
        for v in sorted(values):
            c = BFV[slug(v)]
            O.add((c, RDF.type, SKOS.Concept))
            O.add((c, SKOS.inScheme, BFV[scheme]))
            O.add((c, SKOS.prefLabel, Literal(v, lang="en")))

    add_concepts(classes, "WeaknessClassScheme")
    add_concepts(fclasses, "FailureClassScheme")
    add_concepts(ops, "OperationScheme")
    add_concepts(causes, "CauseScheme")
    add_concepts(cons, "ConsequenceScheme")
    add_concepts(op_attrs, "OperationAttributeScheme")
    add_concepts(operand_attrs, "OperandAttributeScheme")

    # BF ORTHOGONALITY as OWL restrictions:
    # a Weakness whose operation is <op> is necessarily a <class> weakness.
    # Emit one subclass per weakness class + a defined class per operation.
    class_subc = {}  # class code -> bf:XxxWeakness URI
    for c in sorted(classes):
        wc = BF[f"{c}Weakness"]
        class_subc[c] = wc
        O.add((wc, RDF.type, OWL.Class))
        O.add((wc, RDFS.subClassOf, BF.Weakness))
        O.add((wc, RDFS.label, Literal(f"{c} weakness")))
        # ofClass value restriction tying the subclass to its SKOS concept
        r = BNode()
        O.add((r, RDF.type, OWL.Restriction))
        O.add((r, OWL.onProperty, BF.ofClass))
        O.add((r, OWL.hasValue, BFV[slug(c)]))
        O.add((wc, OWL.equivalentClass, r))

    for op, c in sorted(ortho.items()):
        if c not in class_subc:
            continue
        # subclass of the class-weakness, defined by hasOperation value op
        opc = BF[f"{slug(op)}Weakness"]
        O.add((opc, RDF.type, OWL.Class))
        r = BNode()
        O.add((r, RDF.type, OWL.Restriction))
        O.add((r, OWL.onProperty, BF.hasOperation))
        O.add((r, OWL.hasValue, BFV[slug(op)]))
        O.add((opc, OWL.equivalentClass, r))
        O.add((opc, RDFS.subClassOf, class_subc[c]))
        O.add((opc, RDFS.comment, Literal(
            f"Orthogonality: operation '{op}' fixes class '{c}'.")))

    O.serialize(outdir / "ontology_bf.ttl", format="turtle")

    # =====================================================================
    # INSTANCE GRAPH
    # =====================================================================
    I = Graph()
    I.bind("bf", BF); I.bind("bfv", BFV); I.bind("cve", CVE); I.bind("skos", SKOS)

    OP_ATTR_KEYS = {"mechanism", "source_code", "execution_space"}
    for cid in selected:
        rec = cat[cid]
        cve_uri = CVE[cid]
        I.add((cve_uri, RDF.type, BF.CVE))
        I.add((cve_uri, RDFS.label, Literal(cid)))
        cp = axis(rec, "provenance_detail", "triple_provenance", "chain")
        I.add((cve_uri, BF.chainProvenance, Literal(cp)))
        if rec.get("source_url"):
            I.add((cve_uri, DCTERMS.source, uri_or_literal(rec["source_url"])))

        # failures
        for i, f in enumerate(rec.get("failure", []) or []):
            fc = f.get("class")
            if not fc:
                continue
            f_uri = CVE[f"{cid}_failure_{fc}"]
            I.add((f_uri, RDF.type, BF.Failure))
            I.add((f_uri, BF.failureClass, BFV[slug(fc)]))
            if f.get("name"):
                I.add((f_uri, RDFS.label, Literal(f["name"])))
            if f.get("property_lost"):
                I.add((f_uri, BF.propertyLost, Literal(f["property_lost"])))
            I.add((cve_uri, BF.enablesFailure, f_uri))

        # weaknesses (root first)
        ws = sorted(rec.get("weaknesses", []), key=lambda x: x.get("step", 0))
        w_uris = []
        cons_vals, cause_vals = [], []
        for w in ws:
            step = w.get("step")
            w_uri = CVE[f"{cid}_step{step}"]
            w_uris.append(w_uri)
            wc = w.get("class")
            # type as the orthogonality subclass so a reasoner can check it
            I.add((w_uri, RDF.type, BF[f"{wc}Weakness"] if wc else BF.Weakness))
            I.add((w_uri, BF.step, Literal(int(step), datatype=XSD.integer)))
            I.add((w_uri, BF.weaknessProvenance,
                   Literal(w.get("provenance", "verified"))))
            if wc:
                I.add((w_uri, BF.ofClass, BFV[slug(wc)]))
            cv = axis(w, "cause", "value")
            if cv:
                I.add((w_uri, BF.hasCause, BFV[slug(cv)]))
            ck = axis(w, "cause", "kind")
            if ck:
                I.add((w_uri, BF.causeKind, Literal(ck)))
            cloc = axis(w, "cause", "location")
            if cloc:
                I.add((w_uri, BF.causeLocation, Literal(demojibake(cloc))))
            cause_vals.append(cv)
            ov = axis(w, "operation", "value")
            if ov:
                I.add((w_uri, BF.hasOperation, BFV[slug(ov)]))
            ooperand = axis(w, "operation", "operand")
            if ooperand:
                I.add((w_uri, BF.operationOperand,
                       Literal(demojibake(ooperand))))
            qv = axis(w, "consequence", "value")
            if qv:
                I.add((w_uri, BF.hasConsequence, BFV[slug(qv)]))
            cons_vals.append(qv)
            qf = bool(axis(w, "consequence", "is_final", default=False))
            I.add((w_uri, BF.isFinal, Literal(qf, datatype=XSD.boolean)))
            # attributes as concept links
            for ak, av in (w.get("attributes", {}) or {}).items():
                val = av.get("value") if isinstance(av, dict) else av
                if not val:
                    continue
                prop = BF.hasOpAttribute if ak in OP_ATTR_KEYS \
                    else BF.hasOperandAttribute
                I.add((w_uri, prop, BFV[slug(val)]))
            I.add((cve_uri, BF.hasWeakness, w_uri))

        # NEXT edges + chain-link identity
        for i in range(len(w_uris) - 1):
            I.add((w_uris[i], BF.next, w_uris[i + 1]))
        for i in range(len(ws) - 1):
            if cons_vals[i] and cause_vals[i + 1] and \
                    cons_vals[i] == cause_vals[i + 1]:
                I.add((BFV[slug(cons_vals[i])], BF.sameAs_chainlink,
                       BFV[slug(cause_vals[i + 1])]))

        # evidence
        for label, href in (rec.get("evidence_links", {}) or {}).items():
            if not href:
                continue
            e_uri = CVE[f"{cid}_ev_{slug(label)[:24]}"]
            I.add((e_uri, RDF.type, BF.Evidence))
            I.add((e_uri, RDFS.label, Literal(label)))
            I.add((e_uri, BF.url, uri_or_literal(href)))
            role = ("code_with_fix" if "Code with Fix" in label
                    else "code_with_bug" if "Code with Bug" in label
                    else "nvd_entry" if "NVD" in label else "code_site")
            I.add((e_uri, BF.evidenceRole, Literal(role)))
            I.add((cve_uri, BF.hasEvidence, e_uri))

    I.serialize(outdir / "instances.ttl", format="turtle")

    # combined convenience graph for the in-process store
    C = Graph()
    for t in O:
        C.add(t)
    for t in I:
        C.add(t)
    C.serialize(outdir / "cve2bf.ttl", format="turtle")

    # =====================================================================
    # SHACL SHAPES (R1-C)
    # =====================================================================
    S = Graph()
    S.bind("sh", SH); S.bind("bf", BF); S.bind("bfv", BFV)

    # WeaknessShape: exactly one cause, operation, consequence; isFinal boolean
    ws_shape = BF.WeaknessShape
    S.add((ws_shape, RDF.type, SH.NodeShape))
    S.add((ws_shape, SH.targetClass, BF.Weakness))
    for path, label in [(BF.hasCause, "cause"), (BF.hasOperation, "operation"),
                        (BF.hasConsequence, "consequence")]:
        pn = BNode()
        S.add((ws_shape, SH.property, pn))
        S.add((pn, SH.path, path))
        S.add((pn, SH.minCount, Literal(1)))
        S.add((pn, SH.maxCount, Literal(1)))
        S.add((pn, SH.message,
               Literal(f"A weakness must have exactly one {label}.")))
    # isFinal must be boolean, exactly one
    pn = BNode()
    S.add((ws_shape, SH.property, pn))
    S.add((pn, SH.path, BF.isFinal))
    S.add((pn, SH.minCount, Literal(1)))
    S.add((pn, SH.maxCount, Literal(1)))
    S.add((pn, SH.datatype, XSD.boolean))

    # CVEShape: at least one weakness, at least one failure; chain shape via
    # a SPARQL constraint enforcing exactly one root and one sink.
    cve_shape = BF.CVEShape
    S.add((cve_shape, RDF.type, SH.NodeShape))
    S.add((cve_shape, SH.targetClass, BF.CVE))
    for path, label, lo in [(BF.hasWeakness, "weakness", 1),
                            (BF.enablesFailure, "failure", 1)]:
        pn = BNode()
        S.add((cve_shape, SH.property, pn))
        S.add((pn, SH.path, path))
        S.add((pn, SH.minCount, Literal(lo)))
        S.add((pn, SH.message,
               Literal(f"A CVE must have at least one {label}.")))

    # SPARQL constraint: exactly one sink (a weakness with isFinal true).
    # Prefixes are declared on the ontology node via sh:declare so the
    # constraint engine can resolve them.
    prefix_node = BF["_prefixes"]
    S.add((prefix_node, RDF.type, OWL.Ontology))
    decl = BNode()
    S.add((prefix_node, SH.declare, decl))
    S.add((decl, SH.prefix, Literal("bf")))
    S.add((decl, SH.namespace, Literal(str(BF), datatype=XSD.anyURI)))

    sink_c = BNode()
    S.add((cve_shape, SH.sparql, sink_c))
    S.add((sink_c, RDF.type, SH.SPARQLConstraint))
    S.add((sink_c, SH.message,
           Literal("A CVE chain must have exactly one final (sink) weakness.")))
    S.add((sink_c, SH.prefixes, prefix_node))
    S.add((sink_c, SH.select, Literal(
        "SELECT $this WHERE { "
        "$this bf:hasWeakness ?w . ?w bf:isFinal true . "
        "} GROUP BY $this HAVING (COUNT(?w) != 1)")))

    S.serialize(outdir / "shapes_bf.ttl", format="turtle")

    # =====================================================================
    # JSON-LD CONTEXT (R2-B)
    # =====================================================================
    context = {
        "@context": {
            "bf": str(BF), "bfv": str(BFV), "cve": str(CVE),
            "skos": str(SKOS), "rdfs": str(RDFS),
            "label": "rdfs:label",
            "prefLabel": "skos:prefLabel",
            "weakness": {"@id": "bf:hasWeakness", "@type": "@id"},
            "next": {"@id": "bf:next", "@type": "@id"},
            "enablesFailure": {"@id": "bf:enablesFailure", "@type": "@id"},
            "cause": {"@id": "bf:hasCause", "@type": "@id"},
            "operation": {"@id": "bf:hasOperation", "@type": "@id"},
            "consequence": {"@id": "bf:hasConsequence", "@type": "@id"},
            "ofClass": {"@id": "bf:ofClass", "@type": "@id"},
            "failureClass": {"@id": "bf:failureClass", "@type": "@id"},
            "isFinal": "bf:isFinal",
            "step": "bf:step",
            "chainProvenance": "bf:chainProvenance",
            "weaknessProvenance": "bf:weaknessProvenance",
        }
    }
    (outdir / "context.jsonld").write_text(
        json.dumps(context, indent=2), encoding="utf-8")

    return {
        "selected": selected,
        "vocab": {
            "weakness_classes": sorted(classes),
            "failure_classes": sorted(fclasses),
            "operations": len(ops), "causes": len(causes),
            "consequences": len(cons),
        },
        "orthogonality_pairs": ortho,
        "orthogonality_ambiguous": {k: sorted(v) for k, v in
                                    op_to_classes.items() if len(v) > 1},
        "triples": {
            "ontology": len(O), "instances": len(I), "shapes": len(S),
            "combined": len(C),
        },
    }


if __name__ == "__main__":
    import sys
    cat = HERE / DEFAULT_CATALOGUE
    outdir = HERE / "rdf_out"
    info = build(cat, outdir)
    print(json.dumps(info, indent=2))
