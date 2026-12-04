FROM mcr.microsoft.com/playwright/python@sha256:59cd210e49bfff2705f50a78ee85563b73f2e2f8875808533c69a3f8d83063f1
RUN python3 -m pip install --no-cache-dir playwright==1.65.3 ddddocr==1.6.1 \
    && python3 -m pip freeze > /python-versions.txt
