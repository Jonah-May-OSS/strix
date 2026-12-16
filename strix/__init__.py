import os


# Prevent LiteLLM from loading local dotenv files at import time.
os.environ.setdefault("LITELLM_MODE", "PRODUCTION")
