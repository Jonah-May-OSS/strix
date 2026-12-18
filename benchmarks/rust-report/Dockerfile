# Build only from a staging directory containing the offline reporting files.
FROM scratch AS rust
COPY --chmod=0555 report-bench /report-bench
USER 65532:65532
ENTRYPOINT ["/report-bench"]

FROM python:3.13-alpine AS python
WORKDIR /app
COPY baseline /app/benchmarks/rust-report/target/baseline
COPY reference.py /app/reference.py
USER 65532:65532
ENTRYPOINT ["python", "-B", "/app/reference.py"]
