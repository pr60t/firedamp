"""
Open WebUI User Management Mixin.
Handles administrative user provisioning, deletion, and lifecycle checks.
"""

from __future__ import annotations

import logging
from typing import Dict, Any, Optional, List

from core.engine import sanitize_sensitive_text

logger = logging.getLogger("firedamp.adapters.openwebui.user_mgmt")


class OpenWebUIUserManagementMixin:
    """Administrative user management methods for Open WebUI."""

    def check_admin_permissions(self, base_url: str, admin_token: str) -> bool:
        """
        Verify that admin_token has administrative access on Open WebUI.
        Calls GET /api/v1/users/ with the Bearer token.
        Returns True ONLY if server responds with a list of users or role="admin" from GET /api/v1/auths/.
        Fails closed on 401/403 or errors.
        """
        if not admin_token or not admin_token.strip():
            return False

        base = base_url.rstrip("/")
        headers = {"Authorization": f"Bearer {admin_token.strip()}"}

        try:
            # 1. Primary check: GET /api/v1/users/ (admin-only endpoint)
            res = self._json_request(f"{base}/api/v1/users/", method="GET", headers=headers)
            if isinstance(res, list):
                return True
            if isinstance(res, dict) and "error" not in res:
                code = res.get("code")
                if not (isinstance(code, int) and not isinstance(code, bool) and code >= 400):
                    if any(isinstance(res.get(k), list) for k in ("data", "items", "users")):
                        return True

            # 2. Secondary check: GET /api/v1/auths/ returning role=="admin"
            auth_res = self._json_request(f"{base}/api/v1/auths/", method="GET", headers=headers)
            if isinstance(auth_res, dict) and auth_res.get("role") == "admin":
                return True

            return False
        except Exception as exc:
            logger.debug(f"Admin permission check failed: {sanitize_sensitive_text(exc)}")
            return False

    @staticmethod
    def _extract_user_items(res: Any) -> tuple[Optional[List[Dict[str, Any]]], Optional[int]]:
        """Extract a user list and optional upstream total from one response."""
        if isinstance(res, list):
            return [item for item in res if isinstance(item, dict)], None
        if isinstance(res, dict):
            for key in ("data", "items", "users"):
                value = res.get(key)
                if isinstance(value, list):
                    return [item for item in value if isinstance(item, dict)], res.get("total")
        return None, None

    def _list_all_users(
        self,
        base_url: str,
        admin_token: str,
    ) -> Optional[List[Dict[str, Any]]]:
        """
        Exhaustively enumerate users, verifying pagination completeness.

        Returns the complete list, or None when completeness cannot be proven
        (transport error, malformed page, shifting total, duplicate IDs across
        pages, truncated/ambiguous pagination, or max-page exhaustion).
        """
        if not admin_token or not admin_token.strip():
            return None
        base = base_url.rstrip("/")
        headers = {"Authorization": f"Bearer {admin_token.strip()}"}
        max_pages = 100
        collected: List[Dict[str, Any]] = []
        seen_ids: set[str] = set()
        expected_total: Optional[int] = None
        first_page_signature: Optional[List[str]] = None

        for page in range(1, max_pages + 1):
            try:
                res = self._json_request(
                    f"{base}/api/v1/users/?page={page}",
                    method="GET",
                    headers=headers,
                )
            except Exception as exc:
                logger.debug(
                    f"User list page {page} lookup failed: {sanitize_sensitive_text(exc)}"
                )
                return None

            items, total = self._extract_user_items(res)
            if items is None:
                logger.debug(f"Malformed or forbidden user list response on page {page}")
                return None

            page_ids: List[str] = []
            for item in items:
                raw_id = item.get("id")
                if raw_id is None or not str(raw_id).strip():
                    logger.debug(f"User list page {page} contains a record with no ID")
                    return None
                page_ids.append(str(raw_id).strip())

            if total is not None:
                # Paginated envelope: prove completeness against an exact total.
                if isinstance(total, bool) or not isinstance(total, int) or total < 0:
                    logger.debug(f"Invalid user total {total!r} on page {page}")
                    return None
                if expected_total is None:
                    expected_total = total
                elif total != expected_total:
                    logger.debug(
                        f"User total shifted during pagination: {expected_total} -> {total}"
                    )
                    return None

                for user_id, item in zip(page_ids, items):
                    if user_id in seen_ids:
                        logger.debug(f"Duplicate user ID {user_id} across pages")
                        return None
                    seen_ids.add(user_id)
                    collected.append(item)

                if len(collected) == expected_total:
                    return collected
                if len(collected) > expected_total:
                    logger.debug(
                        f"Collected {len(collected)} users but total is {expected_total}"
                    )
                    return None
                if not items:
                    logger.debug("Empty user page before reaching reported total")
                    return None
                continue

            # Plain-list responses: probe subsequent pages to detect either real
            # pagination or an endpoint that ignores the page parameter.
            if page == 1:
                if len(set(page_ids)) != len(page_ids):
                    logger.debug("Duplicate user IDs within the first user page")
                    return None
                first_page_signature = list(page_ids)
                collected.extend(items)
                seen_ids.update(page_ids)
                continue

            if page_ids == first_page_signature:
                # The endpoint returns the same complete first page for every
                # page number, so it is not paginating.
                return collected

            if not items:
                return collected

            for user_id, item in zip(page_ids, items):
                if user_id in seen_ids:
                    logger.debug(f"Duplicate user ID {user_id} across pages")
                    return None
                seen_ids.add(user_id)
                collected.append(item)

        logger.warning(f"Exceeded max user-list pagination limit ({max_pages} pages)")
        return None

    def get_user(
        self,
        base_url: str,
        admin_token: str,
        user_id: str,
    ) -> Optional[Dict[str, Any]]:
        """
        Retrieve the authoritative server-side record for an exact user ID.
        Fails closed: returns None when the account is absent or cannot be verified.
        """
        if not user_id or not isinstance(user_id, str) or not user_id.strip():
            return None
        if not admin_token or not admin_token.strip():
            return None

        base = base_url.rstrip("/")
        headers = {"Authorization": f"Bearer {admin_token.strip()}"}
        uid = user_id.strip()

        try:
            res = self._json_request(
                f"{base}/api/v1/users/{uid}",
                method="GET",
                headers=headers,
            )
            if isinstance(res, dict) and res.get("id") is not None:
                if str(res.get("id")).strip() == uid:
                    self._user_direct_lookup_supported = True
                    return res
                return None
            if isinstance(res, dict) and res.get("code") in (401, 403):
                return None
        except Exception as exc:
            logger.debug(f"User lookup failed for ID {uid}: {sanitize_sensitive_text(exc)}")
            return None

        # Fallback for deployments without GET /api/v1/users/{id}. The list must
        # be exhaustively verified; a single page is never treated as complete.
        users = self._list_all_users(base_url, admin_token)
        if users is None:
            return None
        for user in users:
            if str(user.get("id", "")).strip() == uid:
                # The direct endpoint did not return an existing user, so it cannot
                # be trusted as authoritative for deletion verification.
                self._user_direct_lookup_supported = False
                return user
        return None

    def find_users_by_username(
        self,
        base_url: str,
        admin_token: str,
        username: str,
    ) -> Optional[List[Dict[str, Any]]]:
        """
        Enumerate every user whose canonical ``username`` exactly matches.

        Open WebUI user objects normally expose only ``id``, ``name`` (display),
        ``email``, and ``role``; they do not expose a canonical username. When no
        record carries a canonical ``username`` field, this method returns None so
        callers refuse deletion instead of falling back to display-name matching.
        """
        if not username or not isinstance(username, str) or not username.strip():
            return None
        expected_username = username.strip()

        users = self._list_all_users(base_url, admin_token)
        if users is None:
            return None

        exact: List[Dict[str, Any]] = []
        any_canonical_username = False
        for user in users:
            candidate = user.get("username")
            if isinstance(candidate, str) and candidate.strip():
                any_canonical_username = True
                if candidate.strip() == expected_username:
                    exact.append(user)

        if not exact and users and not any_canonical_username:
            logger.warning(
                "Open WebUI user records expose no canonical username field; "
                "refusing username-based identity resolution instead of weakening "
                "the identity check to display-name matching."
            )
            return None
        return exact

    def find_user_by_username(
        self,
        base_url: str,
        admin_token: str,
        username: str,
    ) -> Optional[Dict[str, Any]]:
        """Return the single exact canonical-username match, or None if absent/ambiguous."""
        matches = self.find_users_by_username(base_url, admin_token, username)
        if not matches or len(matches) != 1:
            return None
        return matches[0]

    def provision_user(
        self,
        base_url: str,
        admin_token: str,
        username: str,
        password: str,
        role: str = "user",
    ) -> Dict[str, Any]:
        """
        Provision a test user persona with standard user role using admin credentials.
        Refuses to provision admin-privileged accounts.
        Calls POST /api/v1/users/create (or fallback POST /api/v1/auths/admin/users/create).
        Returns dict with {"user_id": str, "username": str, "email": str, "role": str}.
        """
        if not username or not username.strip():
            raise ValueError("Provisioning requires a non-empty username.")
        if not password or not password.strip():
            raise ValueError("Provisioning requires a non-empty password.")
        if role.lower() == "admin":
            raise ValueError("Refusing to provision test persona with 'admin' role.")

        base = base_url.rstrip("/")
        headers = {"Authorization": f"Bearer {admin_token.strip()}"}
        email = f"{username.strip().lower()}@firedamp-audit.internal"

        payload = {
            "name": username.strip().capitalize(),
            "username": username.strip(),
            "email": email,
            "password": password.strip(),
            "role": role.strip(),
        }

        # Try POST /api/v1/users/create
        res = self._json_request(
            f"{base}/api/v1/users/create",
            method="POST",
            data=payload,
            headers=headers,
        )

        # Fallback to POST /api/v1/auths/admin/users/create if 404 or unsupported
        if isinstance(res, dict) and (res.get("code") == 404 or "error" in res):
            res_fallback = self._json_request(
                f"{base}/api/v1/auths/admin/users/create",
                method="POST",
                data=payload,
                headers=headers,
            )
            if isinstance(res_fallback, dict) and res_fallback.get("id"):
                res = res_fallback

        if not isinstance(res, dict) or not res.get("id"):
            err_msg = res.get("error", "No user ID returned") if isinstance(res, dict) else "Invalid response"
            logger.warning(f"Provisioning failed for {username}: {sanitize_sensitive_text(str(err_msg))}")
            return {"error": sanitize_sensitive_text(str(err_msg)), "code": res.get("code") if isinstance(res, dict) else 500}

        return {
            "user_id": str(res["id"]).strip(),
            "username": username.strip(),
            "email": email,
            "role": role.strip(),
        }

    def delete_user(self, base_url: str, admin_token: str, user_id: str) -> bool:
        """
        Delete a user account by exact server-side ID using admin credentials.
        Calls DELETE /api/v1/users/{user_id}.
        Returns True if deletion succeeded or was confirmed.
        """
        if not user_id or not isinstance(user_id, str) or not user_id.strip():
            return False
        if not admin_token or not isinstance(admin_token, str) or not admin_token.strip():
            return False

        base = base_url.rstrip("/")
        headers = {"Authorization": f"Bearer {admin_token.strip()}"}

        try:
            res = self._json_request(
                f"{base}/api/v1/users/{user_id.strip()}",
                method="DELETE",
                headers=headers,
            )
            if res is True:
                return True
            if res is False or res is None:
                return False
            if isinstance(res, dict):
                code = res.get("code")
                if code == 404:
                    return True
                if "error" in res or (isinstance(code, int) and not isinstance(code, bool) and code >= 400):
                    return False
                msg = res.get("message")
                if isinstance(msg, str) and "deleted" in msg.lower():
                    return True
                if res.get("status") is True:
                    return True
                if res == {}:
                    return True
            return False
        except Exception as exc:
            logger.debug(f"User deletion failed for ID {user_id}: {sanitize_sensitive_text(exc)}")
            return False

    def verify_user_deleted(self, base_url: str, admin_token: str, user_id: str) -> bool:
        """
        Verify that a user account has been deleted server-side.

        Uses authoritative direct lookup (GET /api/v1/users/{id}) first. Absence
        from a single user-list page is never treated as deletion: if direct lookup
        is inconclusive, the complete user list must be exhaustively enumerated and
        verified, otherwise verification fails closed.
        """
        if not user_id or not isinstance(user_id, str) or not user_id.strip():
            return False
        if not admin_token or not isinstance(admin_token, str) or not admin_token.strip():
            return False

        base = base_url.rstrip("/")
        headers = {"Authorization": f"Bearer {admin_token.strip()}"}
        uid = user_id.strip()
        direct_absent = False

        try:
            res = self._json_request(
                f"{base}/api/v1/users/{uid}",
                method="GET",
                headers=headers,
            )
            if isinstance(res, dict):
                if res.get("id") is not None:
                    # Any record returned by the direct endpoint means the account
                    # is either still present or the response cannot prove absence.
                    return False
                code = res.get("code")
                error_text = str(res.get("error", "")).lower()
                if code == 404 or "not found" in error_text:
                    direct_absent = True
                elif code in (401, 403):
                    return False
            elif isinstance(res, list):
                # Unexpected direct response shape; fall through to exhaustive list.
                direct_absent = False
        except Exception as exc:
            logger.debug(f"Verify user deleted lookup failed for {uid}: {sanitize_sensitive_text(exc)}")
            direct_absent = False

        # Corroborate with an exhaustively verified list when available. A complete
        # list is authoritative even if direct lookup was unavailable.
        users = self._list_all_users(base_url, admin_token)
        if users is not None:
            existing_ids = {str(u.get("id", "")).strip() for u in users}
            return uid not in existing_ids

        # A bare 404 is only authoritative when this adapter instance previously
        # proved that the direct endpoint returns real user records. Otherwise the
        # 404 may simply mean the endpoint is unsupported, so fail closed.
        return direct_absent and bool(
            getattr(self, "_user_direct_lookup_supported", False)
        )
