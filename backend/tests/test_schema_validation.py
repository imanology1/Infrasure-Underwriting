"""Tests for Pydantic schema validation — domain format, role enum, etc."""

import pytest
from pydantic import ValidationError

from app.schemas.schemas import AssessmentRequest, UserCreate, UserRole


class TestDomainValidation:
    def test_valid_domain(self):
        req = AssessmentRequest(domain="example.com")
        assert req.domain == "example.com"

    def test_domain_with_subdomain(self):
        req = AssessmentRequest(domain="www.example.com")
        assert req.domain == "www.example.com"

    def test_domain_with_protocol_stripped(self):
        req = AssessmentRequest(domain="https://example.com")
        assert req.domain == "example.com"

    def test_domain_with_path_stripped(self):
        req = AssessmentRequest(domain="https://example.com/page")
        assert req.domain == "example.com"

    def test_domain_lowercased(self):
        req = AssessmentRequest(domain="EXAMPLE.COM")
        assert req.domain == "example.com"

    def test_domain_whitespace_stripped(self):
        req = AssessmentRequest(domain="  example.com  ")
        assert req.domain == "example.com"

    def test_invalid_domain_rejected(self):
        with pytest.raises(ValidationError):
            AssessmentRequest(domain="not a domain")

    def test_empty_string_rejected(self):
        with pytest.raises(ValidationError):
            AssessmentRequest(domain="")

    def test_ip_address_rejected(self):
        with pytest.raises(ValidationError):
            AssessmentRequest(domain="192.168.1.1")

    def test_single_label_rejected(self):
        with pytest.raises(ValidationError):
            AssessmentRequest(domain="localhost")


class TestUserRoleValidation:
    def test_valid_roles(self):
        for role in ("admin", "underwriter", "portfolio_manager"):
            user = UserCreate(
                email="test@example.com",
                password="securepassword",
                full_name="Test User",
                role=role,
            )
            assert user.role == role

    def test_invalid_role_rejected(self):
        with pytest.raises(ValidationError):
            UserCreate(
                email="test@example.com",
                password="securepassword",
                full_name="Test User",
                role="superadmin",
            )

    def test_default_role_is_underwriter(self):
        user = UserCreate(
            email="test@example.com",
            password="securepassword",
            full_name="Test User",
        )
        assert user.role == UserRole.underwriter

    def test_short_password_rejected(self):
        with pytest.raises(ValidationError):
            UserCreate(
                email="test@example.com",
                password="short",
                full_name="Test User",
            )
