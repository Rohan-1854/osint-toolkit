import logging
from flask.logging import default_handler

class TokenMaskingFilter(logging.Filter):
    def filter(self, record):
        if hasattr(record, 'msg') and 'token=' in str(record.msg):
            import re
            record.msg = re.sub(r'token=[A-Za-z0-9._%-]{20,}', 'token=***MASKED***', str(record.msg))
        return True

default_handler.addFilter(TokenMaskingFilter())
