import os
import unittest
from unittest.mock import patch

from bombini_logspot.llm import DEFAULT_REQUEST_TIMEOUT, create_llm


class CreateLlmTest(unittest.TestCase):
    def test_prefers_api_key_and_model(self) -> None:
        environment = {
            "API_KEY": "key",
            "MODEL": "model",
            "BASE_URL": "https://example.test/v1",
        }

        with (
            patch("bombini_logspot.llm.load_dotenv"),
            patch.dict(os.environ, environment, clear=True),
            patch("bombini_logspot.llm.ChatOpenAI") as chat,
        ):
            create_llm()

        chat.assert_called_once_with(
            model="model",
            api_key="key",
            base_url="https://example.test/v1",
            temperature=0,
            timeout=120.0,
            max_retries=0,
        )

    def test_falls_back_to_openai_variables(self) -> None:
        environment = {
            "OPENAI_API_KEY": "key",
            "OPENAI_MODEL": "model",
            "OPENAI_BASE_URL": "https://example.test/v1",
        }

        with (
            patch("bombini_logspot.llm.load_dotenv"),
            patch.dict(os.environ, environment, clear=True),
            patch("bombini_logspot.llm.ChatOpenAI") as chat,
        ):
            create_llm()

        self.assertEqual(chat.call_args.kwargs["model"], "model")
        self.assertEqual(chat.call_args.kwargs["api_key"], "key")

    def test_explicit_model_wins(self) -> None:
        environment = {
            "API_KEY": "key",
            "MODEL": "environment-model",
        }

        with (
            patch("bombini_logspot.llm.load_dotenv"),
            patch.dict(os.environ, environment, clear=True),
            patch("bombini_logspot.llm.ChatOpenAI") as chat,
        ):
            create_llm(model="explicit-model")

        self.assertEqual(chat.call_args.kwargs["model"], "explicit-model")

    def test_missing_api_key(self) -> None:
        with (
            patch("bombini_logspot.llm.load_dotenv"),
            patch.dict(os.environ, {"MODEL": "model"}, clear=True),
            self.assertRaisesRegex(RuntimeError, "API_KEY"),
        ):
            create_llm()

    def test_missing_model(self) -> None:
        with (
            patch("bombini_logspot.llm.load_dotenv"),
            patch.dict(os.environ, {"API_KEY": "key"}, clear=True),
            self.assertRaisesRegex(RuntimeError, "MODEL"),
        ):
            create_llm()

    def test_request_timeout_from_environment(self) -> None:
        environment = {"API_KEY": "key", "MODEL": "model", "REQUEST_TIMEOUT": "30"}

        with (
            patch("bombini_logspot.llm.load_dotenv"),
            patch.dict(os.environ, environment, clear=True),
            patch("bombini_logspot.llm.ChatOpenAI") as chat,
        ):
            create_llm()

        self.assertEqual(chat.call_args.kwargs["timeout"], 30.0)

    def test_invalid_request_timeout_falls_back_to_default(self) -> None:
        for value in ("abc", "0", "-5", ""):
            environment = {"API_KEY": "key", "MODEL": "model", "REQUEST_TIMEOUT": value}

            with (
                self.subTest(value=value),
                patch("bombini_logspot.llm.load_dotenv"),
                patch.dict(os.environ, environment, clear=True),
                patch("bombini_logspot.llm.ChatOpenAI") as chat,
            ):
                create_llm()

            self.assertEqual(chat.call_args.kwargs["timeout"], DEFAULT_REQUEST_TIMEOUT)

    def test_client_retries_are_disabled(self) -> None:
        # Investigator is the only retry layer, so timeouts are not multiplied.
        environment = {"API_KEY": "key", "MODEL": "model"}

        with (
            patch("bombini_logspot.llm.load_dotenv"),
            patch.dict(os.environ, environment, clear=True),
            patch("bombini_logspot.llm.ChatOpenAI") as chat,
        ):
            create_llm()

        self.assertEqual(chat.call_args.kwargs["max_retries"], 0)


if __name__ == "__main__":
    unittest.main()
