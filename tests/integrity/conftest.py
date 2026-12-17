import pytest
from app.integrity import (AuditLog, LeakTracer, VariantGenerator, VariantRegistry,
                           Watermarker, connect_sqlite)
from tests.integrity.helpers import make_bank


@pytest.fixture
def db():
    return connect_sqlite()


@pytest.fixture
def bank():
    return make_bank(20)


@pytest.fixture
def env(db):
    reg = VariantRegistry(db)
    gen = VariantGenerator(b"M" * 32, reg)
    wm = Watermarker(b"W" * 32)
    audit = AuditLog(db, b"A" * 32)
    return dict(db=db, reg=reg, gen=gen, wm=wm, audit=audit, tracer=LeakTracer(reg, wm))
