from werkzeug.datastructures import ImmutableMultiDict
from werkzeug.test import create_environ
from werkzeug.wrappers import Request
from pygeoapi.api import APIRequest

def make_api_request():
    environ = create_environ(base_url="http://localhost:5000/")
    request = Request(environ)
    request.args = ImmutableMultiDict()
    return APIRequest.from_flask(request, supported_locales=["en-US", "fr-CA"])
