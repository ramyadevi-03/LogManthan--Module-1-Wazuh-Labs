FROM python:3.12.12-alpine3.22@sha256:848ba4413eb897e225159b8fc1b02094576cbae4aa73fc13142608ae2c8c0e32

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /app

COPY scenario_generator/*.py /app/scenario_generator/
COPY answer_key_generator/*.py /app/answer_key_generator/
COPY grading/*.py /app/grading/
COPY labs/ /app/labs/
COPY tests/ /app/tests/

RUN mkdir -p /app/answer_key_generator/keys /grading/reports

USER 10001:10001

ENTRYPOINT ["python"]
