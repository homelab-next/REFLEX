"""A stand-in for the model (design section 12): returns recorded answers, including bad ones. No
test reaches Bedrock."""
from reflex.model import ModelRefused, ModelResult, ModelUnavailable


class FakeModel:
    def __init__(self, *answers, tokens=(1000, 200)):
        self.answers, self.calls, self.tokens = list(answers), [], tokens

    def __call__(self, system, user, max_tokens):
        self.calls.append({"system": system, "user": user, "max_tokens": max_tokens})
        a = self.answers.pop(0) if len(self.answers) > 1 else self.answers[0]
        if isinstance(a, Exception):
            raise a
        return ModelResult(text=a, input_tokens=self.tokens[0], output_tokens=self.tokens[1])


class MemUsage:
    def __init__(self, day=0, month=0):
        self.day, self.month, self.added, self.counters = day, month, [], {}

    def count(self, name):
        return self.counters.get(name, 0)

    def bump(self, name):
        self.counters[name] = self.counters.get(name, 0) + 1

    def used(self, day, month):
        return self.day, self.month

    def add(self, day, month, tokens):
        self.day += tokens
        self.month += tokens
        self.added.append(tokens)


REFUSAL = ModelRefused("refusal")
DOWN = ModelUnavailable("error:ThrottlingException")
