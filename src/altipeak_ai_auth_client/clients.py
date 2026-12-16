import httpx
from altipeak_ai_auth import AuthCodeCallbackException
from altipeak_ai_auth.exceptions import AuthException


class AuthClient:

    def __init__(
        self,
        endpoint: str,
        api_key: str,
        *,
        verify_ssl: bool = True,
        timeout: int = 10,
    ):
        self.endpoint = endpoint
        self.api_key = api_key
        self.verify_ssl = verify_ssl
        self.timeout = timeout

    async def get_token(
        self,
        token_id: str,
        user_id: str
    ) -> str:

        url = f"{self.endpoint}/api/v1/token"
        headers = {
            "Authorization": f"Bearer {self.api_key}"
        }
        data = {
            "token_id": token_id,
            "user_id": user_id,
        }

        async with httpx.AsyncClient(verify=self.verify_ssl, timeout=self.timeout) as client:
            response = await client.post(url, headers=headers, json=data)

        if response.status_code == 200:
            data = response.json()
            code = data["code"]

            if code == 'access_token':
                return data["access_token"]
            elif code == 'auth_code_callback':
                raise AuthCodeCallbackException(
                    auth_url=data["auth_url"]
                )
            else:
                raise AuthException(f"Unexpected code: {code}")
        else:
            raise AuthException(f"Request failed with status code {response.status_code}")
