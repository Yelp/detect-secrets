"""
This plugin searches for NPM tokens
"""
import re

from detect_secrets.plugins.base import RegexBasedDetector


class NpmDetector(RegexBasedDetector):
    """Scans for NPM tokens."""
    secret_type = 'NPM tokens'

    denylist = [
        # npmrc auth settings, e.g.
        #   //registry.npmjs.org/:_authToken=npm_...
        #   //registry.example.com/:_auth=<base64 credentials>
        #   //registry.example.com/:_password=<base64 password>
        # ref. https://docs.npmjs.com/cli/v10/configuring-npm/npmrc#auth-related-configuration
        # Environment-variable references such as ${_authToken} placeholders
        # (written as ${NPM_TOKEN} in .npmrc files) are not literal secrets.
        re.compile(
            r'\/\/.+\/:(?:_authToken|_auth|_password)=\s*'
            r'(?!\$\{)([^\s\'\"]+)',
        ),
    ]
