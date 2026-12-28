FROM mcr.microsoft.com/playwright/python:v1.49.0-noble

# The Microsoft Python base image ships the browser binaries (/ms-playwright)
# but not the Python package itself. Install the matching 1.49.0 client.
RUN pip install --no-cache-dir playwright==1.49.0
ENV PLAYWRIGHT_BROWSERS_PATH=/ms-playwright
