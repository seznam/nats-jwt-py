#    Copyright 2024 Seznam.cz, a.s.
#
#    Licensed under the Apache License, Version 2.0 (the "License");
#    you may not use this file except in compliance with the License.
#    You may obtain a copy of the License at
#
#        http://www.apache.org/licenses/LICENSE-2.0
#
#    Unless required by applicable law or agreed to in writing, software
#    distributed under the License is distributed on an "AS IS" BASIS,
#    WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
#    See the License for the specific language governing permissions and
#    limitations under the License.

from __future__ import annotations

from dataclasses import dataclass
from functools import singledispatchmethod
from typing import Generator, Literal


@dataclass(eq=False)
class ValidationIssue(Exception):
    Description: str
    Blocking: bool = True
    TimeCheck: bool = False

    def __str__(self):
        return self.Description


@dataclass
class ValidationResults:
    issues: list[ValidationIssue]

    def __init__(self):
        self.issues = []

    @singledispatchmethod
    def add(self, issue: ValidationIssue, **_):
        self.issues.append(issue)

    @add.register(str)
    def _(self, issue: str, *, level: Literal["e", "w", "tc", "b"] = "e"):
        """Add an issue to the validation results

        :param issue: Description of the issue
        :param level: Level of the issue
            - e: Error
            - w: Warning
            - tc: TimeCheck
            - b: Blocking
        :return:
        """
        if level not in ("e", "w", "tc", "b"):
            raise ValueError(f"Unknown validation level: {level}")
        self.issues.append(ValidationIssue(issue, level in ("e", "b"), level == "tc"))

    def is_blocking(self, include_time_checks: bool = False) -> bool:
        """
        :return: True if the list contains a blocking error
        """

        return any(
            issue.Blocking or (include_time_checks and issue.TimeCheck)
            for issue in self.issues
        )

    def is_empty(self):
        return len(self.issues) == 0

    def errors(self) -> Generator[ValidationIssue, None, None]:
        yield from (issue for issue in self.issues if issue.Blocking)

    def warnings(self) -> Generator[ValidationIssue, None, None]:
        yield from (issue for issue in self.issues if not issue.Blocking)
