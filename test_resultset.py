"""Module 0 smoke test: build a ResultSet, write it to JSON, read it back."""
from racelogic.resultset import ResultSet, ResponseRecord, save_resultsets, load_resultsets

# 1. Build a sample batch by hand
rs = ResultSet(
    target="http://localhost:3000/rest/basket/1/coupon/TESTCOUPON",
    flaw_class="coupon",
    mode="single_packet",
    concurrency=2,
    run_id=0,
    responses=[
        ResponseRecord(request_index=0, status=200,
                       headers={"content-type": "application/json"},
                       body='{"discount": 10, "applied": true}',
                       latency_ms=41.2, sent_offset_ms=0.0),
        ResponseRecord(request_index=1, status=200,
                       headers={"content-type": "application/json"},
                       body='{"discount": 10, "applied": true}',
                       latency_ms=43.9, sent_offset_ms=0.6),
    ],
)

# 2. Serialize to JSON (what the engine writes to disk)
as_json = rs.model_dump_json(indent=2)
print("---- serialized ResultSet ----")
print(as_json)

# 3. Parse it back (what Marwah's oracle does)
loaded = ResultSet.model_validate_json(as_json)
assert loaded == rs, "round-trip failed"
assert loaded.schema_version == "1.0"
assert len(loaded.responses) == 2

# 4. Save a sample list file Marwah can develop against
save_resultsets([rs], "targets/sample_coupon.json")
again = load_resultsets("targets/sample_coupon.json")
assert again[0] == rs

print("\nOK: schema round-trips and sample written to targets/sample_coupon.json")
