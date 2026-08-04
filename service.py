from sqlalchemy.orm import Session, aliased
from database import SessionLocal
from sqlalchemy import and_, or_
from typing import *
from loguru import logger
from fastapi import Request, UploadFile, HTTPException, status
from fastapi.responses import RedirectResponse, StreamingResponse
import models, schemas
import boto3
import jwt
from datetime import datetime, timezone, date, time
import requests
import math
import os
import json
import random
import asyncio
from pathlib import Path
from dotenv import load_dotenv
from agents import (
    Agent,
    Runner,
    RunConfig,
    ModelSettings,
    InputGuardrail,
    OutputGuardrail,
)
import agent_session_store as store


load_dotenv()


def convert_to_datetime(date_string):
    if isinstance(date_string, datetime):
        return date_string
    if date_string is None:
        return datetime.now()
    if not date_string.strip():
        return datetime.now()
    if "T" in date_string:
        try:
            return datetime.fromisoformat(date_string.replace("Z", "+00:00"))
        except ValueError:
            date_part = date_string.split("T")[0]
            try:
                return datetime.strptime(date_part, "%Y-%m-%d")
            except ValueError:
                return datetime.now()
    else:
        # Try to determine format based on first segment
        parts = date_string.split("-")
        if len(parts[0]) == 4:
            # Likely YYYY-MM-DD format
            try:
                return datetime.strptime(date_string, "%Y-%m-%d")
            except ValueError:
                return datetime.now()

        # Try DD-MM-YYYY format
        try:
            return datetime.strptime(date_string, "%d-%m-%Y")
        except ValueError:
            return datetime.now()

        # Fallback: try YYYY-MM-DD if not already tried
        if len(parts[0]) != 4:
            try:
                return datetime.strptime(date_string, "%Y-%m-%d")
            except ValueError:
                return datetime.now()

        return datetime.now()


class SessionStoreAdapter:

    def load_session(self, session_id: str) -> dict:
        return store.load_session_memory(session_id)

    def save_session(self, session_id: str, data: dict) -> None:
        store.save_session_memory(session_id, data)


_memory_adapter = SessionStoreAdapter()


async def agent_create_session(body: str):
    """Start a new chat session."""
    meta = store.create_session(title=body, session_id=body)
    return meta


async def agent_get_history(session_id: str):
    """Return the human-readable message history for a session."""
    if not store.get_session(session_id):
        raise HTTPException(404, "Session not found")
    messages = store.get_chat_history(session_id)
    return {"session_id": session_id, "messages": messages}


async def _agent_generate_title(
    first_message: str, run_config: RunConfig, agent: Agent
) -> str:
    """Ask the LLM for a short 4-word session title from the first user message."""
    try:
        result = await asyncio.wait_for(
            Runner.run(
                agent,
                f"Give a 4-word title (no quotes, no punctuation) that summarises this message: {first_message[:300]}",
                run_config=run_config,
            ),
            timeout=15,
        )
        title = str(result.final_output).strip()[:60]
        return title if title else first_message[:40]
    except Exception:
        return first_message[:40]


async def get_profiles(
    request: Request,
    db: Session,
):

    query = db.query(models.Profiles)

    profiles_all = query.all()
    profiles_all = (
        [new_data.to_dict() for new_data in profiles_all]
        if profiles_all
        else profiles_all
    )

    res = {
        "status": 200,
        "message": "This is the default message.",
        "data": {"profiles_all": profiles_all},
    }
    return res


async def get_audit_logs(
    request: Request,
    db: Session,
):

    query = db.query(models.AuditLogs)

    audit_logs_all = query.all()
    audit_logs_all = (
        [new_data.to_dict() for new_data in audit_logs_all]
        if audit_logs_all
        else audit_logs_all
    )

    res = {
        "status": 200,
        "message": "This is the default message.",
        "data": {"audit_logs_all": audit_logs_all},
    }
    return res


async def get_auth_user_roles(
    request: Request,
    db: Session,
):

    query = db.query(models.AuthUserRoles)

    auth_user_roles_all = query.all()
    auth_user_roles_all = (
        [new_data.to_dict() for new_data in auth_user_roles_all]
        if auth_user_roles_all
        else auth_user_roles_all
    )

    res = {
        "status": 200,
        "message": "This is the default message.",
        "data": {"auth_user_roles_all": auth_user_roles_all},
    }
    return res


async def get_refresh_tokens(
    request: Request,
    db: Session,
):

    query = db.query(models.RefreshTokens)

    refresh_tokens_all = query.all()
    refresh_tokens_all = (
        [new_data.to_dict() for new_data in refresh_tokens_all]
        if refresh_tokens_all
        else refresh_tokens_all
    )

    res = {
        "status": 200,
        "message": "This is the default message.",
        "data": {"refresh_tokens_all": refresh_tokens_all},
    }
    return res


async def get_refresh_tokens_id(
    request: Request,
    db: Session,
    id: Union[int, float],
):

    query = db.query(models.RefreshTokens)
    query = query.filter(and_(models.RefreshTokens.id == id))

    refresh_tokens_one = query.first()

    refresh_tokens_one = (
        (
            refresh_tokens_one.to_dict()
            if hasattr(refresh_tokens_one, "to_dict")
            else vars(refresh_tokens_one)
        )
        if refresh_tokens_one
        else refresh_tokens_one
    )

    res = {
        "status": 200,
        "message": "This is the default message.",
        "data": {"refresh_tokens_one": refresh_tokens_one},
    }
    return res


async def post_refresh_tokens(
    request: Request,
    db: Session,
    raw_data: schemas.PostRefreshTokens,
):
    user_id: Union[int, float] = raw_data.user_id
    token_hash: str = raw_data.token_hash
    expires_at_dt: str = convert_to_datetime(raw_data.expires_at_dt)
    revoked: Union[int, float] = raw_data.revoked
    created_at_dt: str = convert_to_datetime(raw_data.created_at_dt)

    record_to_be_added = {
        "revoked": revoked,
        "user_id": user_id,
        "token_hash": token_hash,
        "created_at_dt": created_at_dt,
        "expires_at_dt": expires_at_dt,
    }
    new_refresh_tokens = models.RefreshTokens(**record_to_be_added)
    db.add(new_refresh_tokens)
    db.commit()
    db.refresh(new_refresh_tokens)
    refresh_tokens_inserted_record = new_refresh_tokens.to_dict()

    res = {
        "status": 200,
        "message": "This is the default message.",
        "data": {"refresh_tokens_inserted_record": refresh_tokens_inserted_record},
    }
    return res


async def put_refresh_tokens_id(
    request: Request,
    db: Session,
    raw_data: schemas.PutRefreshTokensId,
):
    id: str = raw_data.id
    user_id: Union[int, float] = raw_data.user_id
    token_hash: str = raw_data.token_hash
    expires_at_dt: str = convert_to_datetime(raw_data.expires_at_dt)
    revoked: Union[int, float] = raw_data.revoked
    created_at_dt: str = convert_to_datetime(raw_data.created_at_dt)

    query = db.query(models.RefreshTokens)
    query = query.filter(and_(models.RefreshTokens.id == id))
    refresh_tokens_edited_record = query.first()

    if refresh_tokens_edited_record:
        for key, value in {
            "id": id,
            "revoked": revoked,
            "user_id": user_id,
            "token_hash": token_hash,
            "created_at_dt": created_at_dt,
            "expires_at_dt": expires_at_dt,
        }.items():
            setattr(refresh_tokens_edited_record, key, value)

        db.commit()

        db.refresh(refresh_tokens_edited_record)

        refresh_tokens_edited_record = (
            refresh_tokens_edited_record.to_dict()
            if hasattr(refresh_tokens_edited_record, "to_dict")
            else vars(refresh_tokens_edited_record)
        )

    res = {
        "status": 200,
        "message": "This is the default message.",
        "data": {"refresh_tokens_edited_record": refresh_tokens_edited_record},
    }
    return res


async def delete_refresh_tokens_id(
    request: Request,
    db: Session,
    id: Union[int, float],
):

    query = db.query(models.RefreshTokens)
    query = query.filter(and_(models.RefreshTokens.id == id))

    record_to_delete = query.first()
    if record_to_delete:
        db.delete(record_to_delete)
        db.commit()
        refresh_tokens_deleted = record_to_delete.to_dict()
    else:
        refresh_tokens_deleted = record_to_delete

    res = {
        "status": 200,
        "message": "This is the default message.",
        "data": {"refresh_tokens_deleted": refresh_tokens_deleted},
    }
    return res


async def get_users(
    request: Request,
    db: Session,
):

    query = db.query(models.Users)

    users_all = query.all()
    users_all = (
        [new_data.to_dict() for new_data in users_all] if users_all else users_all
    )

    res = {
        "status": 200,
        "message": "This is the default message.",
        "data": {"users_all": users_all},
    }
    return res


async def get_users_id(
    request: Request,
    db: Session,
    id: Union[int, float],
):

    query = db.query(models.Users)
    query = query.filter(and_(models.Users.id == id))

    users_one = query.first()

    users_one = (
        (users_one.to_dict() if hasattr(users_one, "to_dict") else vars(users_one))
        if users_one
        else users_one
    )

    res = {
        "status": 200,
        "message": "This is the default message.",
        "data": {"users_one": users_one},
    }
    return res


async def post_users(
    request: Request,
    db: Session,
    raw_data: schemas.PostUsers,
):
    email: str = raw_data.email
    password: str = raw_data.password
    created_at_dt: str = convert_to_datetime(raw_data.created_at_dt)

    record_to_be_added = {
        "email": email,
        "password": password,
        "created_at_dt": created_at_dt,
    }
    new_users = models.Users(**record_to_be_added)
    db.add(new_users)
    db.commit()
    db.refresh(new_users)
    users_inserted_record = new_users.to_dict()

    res = {
        "status": 200,
        "message": "This is the default message.",
        "data": {"users_inserted_record": users_inserted_record},
    }
    return res


async def put_users_id(
    request: Request,
    db: Session,
    raw_data: schemas.PutUsersId,
):
    id: str = raw_data.id
    email: str = raw_data.email
    password: str = raw_data.password
    created_at_dt: str = convert_to_datetime(raw_data.created_at_dt)

    query = db.query(models.Users)
    query = query.filter(and_(models.Users.id == id))
    users_edited_record = query.first()

    if users_edited_record:
        for key, value in {
            "id": id,
            "email": email,
            "password": password,
            "created_at_dt": created_at_dt,
        }.items():
            setattr(users_edited_record, key, value)

        db.commit()

        db.refresh(users_edited_record)

        users_edited_record = (
            users_edited_record.to_dict()
            if hasattr(users_edited_record, "to_dict")
            else vars(users_edited_record)
        )

    res = {
        "status": 200,
        "message": "This is the default message.",
        "data": {"users_edited_record": users_edited_record},
    }
    return res


async def delete_users_id(
    request: Request,
    db: Session,
    id: Union[int, float],
):

    query = db.query(models.Users)
    query = query.filter(and_(models.Users.id == id))

    record_to_delete = query.first()
    if record_to_delete:
        db.delete(record_to_delete)
        db.commit()
        users_deleted = record_to_delete.to_dict()
    else:
        users_deleted = record_to_delete

    res = {
        "status": 200,
        "message": "This is the default message.",
        "data": {"users_deleted": users_deleted},
    }
    return res


async def get_profiles_id(
    request: Request,
    db: Session,
    id: Union[int, float],
):

    query = db.query(models.Profiles)
    query = query.filter(and_(models.Profiles.id == id))

    profiles_one = query.first()

    profiles_one = (
        (
            profiles_one.to_dict()
            if hasattr(profiles_one, "to_dict")
            else vars(profiles_one)
        )
        if profiles_one
        else profiles_one
    )

    res = {
        "status": 200,
        "message": "This is the default message.",
        "data": {"profiles_one": profiles_one},
    }
    return res


async def get_audit_logs_id(
    request: Request,
    db: Session,
    id: Union[int, float],
):

    query = db.query(models.AuditLogs)
    query = query.filter(and_(models.AuditLogs.id == id))

    audit_logs_one = query.first()

    audit_logs_one = (
        (
            audit_logs_one.to_dict()
            if hasattr(audit_logs_one, "to_dict")
            else vars(audit_logs_one)
        )
        if audit_logs_one
        else audit_logs_one
    )

    res = {
        "status": 200,
        "message": "This is the default message.",
        "data": {"audit_logs_one": audit_logs_one},
    }
    return res


async def get_auth_user_roles_id(
    request: Request,
    db: Session,
    id: Union[int, float],
):

    query = db.query(models.AuthUserRoles)
    query = query.filter(and_(models.AuthUserRoles.id == id))

    auth_user_roles_one = query.first()

    auth_user_roles_one = (
        (
            auth_user_roles_one.to_dict()
            if hasattr(auth_user_roles_one, "to_dict")
            else vars(auth_user_roles_one)
        )
        if auth_user_roles_one
        else auth_user_roles_one
    )

    res = {
        "status": 200,
        "message": "This is the default message.",
        "data": {"auth_user_roles_one": auth_user_roles_one},
    }
    return res


async def post_auth_user_roles(
    request: Request,
    db: Session,
    raw_data: schemas.PostAuthUserRoles,
):
    user_id: Union[int, float] = raw_data.user_id
    role: str = raw_data.role
    is_verified: Union[int, float] = raw_data.is_verified
    is_active: Union[int, float] = raw_data.is_active
    created_at_dt: str = convert_to_datetime(raw_data.created_at_dt)
    updated_at_dt: str = convert_to_datetime(raw_data.updated_at_dt)

    record_to_be_added = {
        "role": role,
        "user_id": user_id,
        "is_active": is_active,
        "is_verified": is_verified,
        "created_at_dt": created_at_dt,
        "updated_at_dt": updated_at_dt,
    }
    new_auth_user_roles = models.AuthUserRoles(**record_to_be_added)
    db.add(new_auth_user_roles)
    db.commit()
    db.refresh(new_auth_user_roles)
    auth_user_roles_inserted_record = new_auth_user_roles.to_dict()

    res = {
        "status": 200,
        "message": "This is the default message.",
        "data": {"auth_user_roles_inserted_record": auth_user_roles_inserted_record},
    }
    return res


async def post_profiles(
    request: Request,
    db: Session,
    raw_data: schemas.PostProfiles,
):
    user_id: Union[int, float] = raw_data.user_id
    display_name: str = raw_data.display_name
    avatar_url: str = raw_data.avatar_url
    bio: str = raw_data.bio
    phone_number: str = raw_data.phone_number
    birth_date_dt: str = convert_to_datetime(raw_data.birth_date_dt)
    updated_at_dt: str = convert_to_datetime(raw_data.updated_at_dt)

    record_to_be_added = {
        "bio": bio,
        "user_id": user_id,
        "avatar_url": avatar_url,
        "display_name": display_name,
        "phone_number": phone_number,
        "birth_date_dt": birth_date_dt,
        "updated_at_dt": updated_at_dt,
    }
    new_profiles = models.Profiles(**record_to_be_added)
    db.add(new_profiles)
    db.commit()
    db.refresh(new_profiles)
    profiles_inserted_record = new_profiles.to_dict()

    res = {
        "status": 200,
        "message": "This is the default message.",
        "data": {"profiles_inserted_record": profiles_inserted_record},
    }
    return res


async def post_audit_logs(
    request: Request,
    db: Session,
    raw_data: schemas.PostAuditLogs,
):
    user_id: Union[int, float] = raw_data.user_id
    event_type: str = raw_data.event_type
    ip_address: str = raw_data.ip_address
    user_agent: str = raw_data.user_agent
    metadata: str = raw_data.metadata
    created_at_dt: str = convert_to_datetime(raw_data.created_at_dt)

    record_to_be_added = {
        "user_id": user_id,
        "metadata": metadata,
        "event_type": event_type,
        "ip_address": ip_address,
        "user_agent": user_agent,
        "created_at_dt": created_at_dt,
    }
    new_audit_logs = models.AuditLogs(**record_to_be_added)
    db.add(new_audit_logs)
    db.commit()
    db.refresh(new_audit_logs)
    audit_logs_inserted_record = new_audit_logs.to_dict()

    res = {
        "status": 200,
        "message": "This is the default message.",
        "data": {"audit_logs_inserted_record": audit_logs_inserted_record},
    }
    return res


async def put_audit_logs_id(
    request: Request,
    db: Session,
    raw_data: schemas.PutAuditLogsId,
):
    id: str = raw_data.id
    user_id: Union[int, float] = raw_data.user_id
    event_type: str = raw_data.event_type
    ip_address: str = raw_data.ip_address
    user_agent: str = raw_data.user_agent
    metadata: str = raw_data.metadata
    created_at_dt: str = convert_to_datetime(raw_data.created_at_dt)

    query = db.query(models.AuditLogs)
    query = query.filter(and_(models.AuditLogs.id == id))
    audit_logs_edited_record = query.first()

    if audit_logs_edited_record:
        for key, value in {
            "id": id,
            "user_id": user_id,
            "metadata": metadata,
            "event_type": event_type,
            "ip_address": ip_address,
            "user_agent": user_agent,
            "created_at_dt": created_at_dt,
        }.items():
            setattr(audit_logs_edited_record, key, value)

        db.commit()

        db.refresh(audit_logs_edited_record)

        audit_logs_edited_record = (
            audit_logs_edited_record.to_dict()
            if hasattr(audit_logs_edited_record, "to_dict")
            else vars(audit_logs_edited_record)
        )

    res = {
        "status": 200,
        "message": "This is the default message.",
        "data": {"audit_logs_edited_record": audit_logs_edited_record},
    }
    return res


async def delete_audit_logs_id(
    request: Request,
    db: Session,
    id: Union[int, float],
):

    query = db.query(models.AuditLogs)
    query = query.filter(and_(models.AuditLogs.id == id))

    record_to_delete = query.first()
    if record_to_delete:
        db.delete(record_to_delete)
        db.commit()
        audit_logs_deleted = record_to_delete.to_dict()
    else:
        audit_logs_deleted = record_to_delete

    res = {
        "status": 200,
        "message": "This is the default message.",
        "data": {"audit_logs_deleted": audit_logs_deleted},
    }
    return res


async def post_platform_auth_package_mayson_auth_user_login(
    request: Request,
    db: Session,
    raw_data: schemas.PostPlatformAuthPackageMaysonAuthUserLogin,
):
    email: str = raw_data.email
    password: str = raw_data.password

    query = db.query(models.Users)
    query = query.filter(and_(models.Users.email == email))

    oneRecord = query.first()

    oneRecord = (
        (oneRecord.to_dict() if hasattr(oneRecord, "to_dict") else vars(oneRecord))
        if oneRecord
        else oneRecord
    )

    if oneRecord:
        from passlib.hash import md5_crypt

        password_hash_mayson = oneRecord["password"]
        password_valid = md5_crypt.verify(password, password_hash_mayson)
        if password_valid:
            validated_password = True
        else:
            validated_password = False
    else:
        validated_password = False

    login_status: str = "Login initiated"

    if validated_password:

        login_status = "Login success"

    else:

        raise HTTPException(status_code=401, detail="Bad credentials.")

    query = db.query(models.Users)
    query = query.filter(and_(models.Users.email == email))

    user_record = query.first()

    user_record = (
        (
            user_record.to_dict()
            if hasattr(user_record, "to_dict")
            else vars(user_record)
        )
        if user_record
        else user_record
    )

    import jwt
    from datetime import timezone

    secret_key = """trmu8_-7BNimFAhrk8OwGvS-07azAoNu3rLwmoyNWzo="""
    bs_jwt_payload = {
        "exp": int(datetime.now(timezone.utc).timestamp() + 86400),
        "data": user_record,
    }

    generated_jwt = jwt.encode(bs_jwt_payload, secret_key, algorithm="HS256")

    login_status = "Login successful"

    res = {
        "status": 200,
        "message": "Login successful",
        "data": {"jwt": generated_jwt, "login_status": login_status},
    }
    return res


async def put_auth_user_roles_id(
    request: Request,
    db: Session,
    raw_data: schemas.PutAuthUserRolesId,
):
    id: str = raw_data.id
    user_id: Union[int, float] = raw_data.user_id
    role: str = raw_data.role
    is_verified: Union[int, float] = raw_data.is_verified
    is_active: Union[int, float] = raw_data.is_active
    created_at_dt: str = convert_to_datetime(raw_data.created_at_dt)
    updated_at_dt: str = convert_to_datetime(raw_data.updated_at_dt)

    query = db.query(models.AuthUserRoles)
    query = query.filter(and_(models.AuthUserRoles.id == id))
    auth_user_roles_edited_record = query.first()

    if auth_user_roles_edited_record:
        for key, value in {
            "id": id,
            "role": role,
            "user_id": user_id,
            "is_active": is_active,
            "is_verified": is_verified,
            "created_at_dt": created_at_dt,
            "updated_at_dt": updated_at_dt,
        }.items():
            setattr(auth_user_roles_edited_record, key, value)

        db.commit()

        db.refresh(auth_user_roles_edited_record)

        auth_user_roles_edited_record = (
            auth_user_roles_edited_record.to_dict()
            if hasattr(auth_user_roles_edited_record, "to_dict")
            else vars(auth_user_roles_edited_record)
        )

    res = {
        "status": 200,
        "message": "This is the default message.",
        "data": {"auth_user_roles_edited_record": auth_user_roles_edited_record},
    }
    return res


async def delete_auth_user_roles_id(
    request: Request,
    db: Session,
    id: Union[int, float],
):

    query = db.query(models.AuthUserRoles)
    query = query.filter(and_(models.AuthUserRoles.id == id))

    record_to_delete = query.first()
    if record_to_delete:
        db.delete(record_to_delete)
        db.commit()
        auth_user_roles_deleted = record_to_delete.to_dict()
    else:
        auth_user_roles_deleted = record_to_delete

    res = {
        "status": 200,
        "message": "This is the default message.",
        "data": {"auth_user_roles_deleted": auth_user_roles_deleted},
    }
    return res


async def get_platform_auth_package_mayson_sso_auth_callback(
    request: Request,
    db: Session,
):

    user_identity: str = "i"

    user_password: str = "top_secret_area_51"

    from passlib.hash import md5_crypt

    encrypt_pass = md5_crypt.hash(user_password)

    # get user email from request

    try:
        param_obj = dict(request.query_params)

        not_found_page = "https://mayson.dev/not-found"
        user_identity = param_obj.get(
            "user_email", "no-user-identity-received-from-backend"
        )
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(500, str(e))

    query = db.query(models.Users)
    query = query.filter(and_(models.Users.email == user_identity))
    has_a_record = query.count() > 0

    if has_a_record:
        pass

    else:

        record_to_be_added = {"email": user_identity, "password": encrypt_pass}
        new_users = models.Users(**record_to_be_added)
        db.add(new_users)
        db.commit()
        db.refresh(new_users)
        post_user_record = new_users.to_dict()

    query = db.query(models.Users)
    query = query.filter(and_(models.Users.email == user_identity))

    user_record = query.first()

    user_record = (
        (
            user_record.to_dict()
            if hasattr(user_record, "to_dict")
            else vars(user_record)
        )
        if user_record
        else user_record
    )

    import jwt
    from datetime import timezone

    secret_key = """trmu8_-7BNimFAhrk8OwGvS-07azAoNu3rLwmoyNWzo="""
    bs_jwt_payload = {
        "exp": int(datetime.now(timezone.utc).timestamp() + 86400),
        "data": user_record,
    }

    generated_jwt = jwt.encode(bs_jwt_payload, secret_key, algorithm="HS256")

    # define client

    try:
        request_token = generated_jwt or "no-generated-jwt"
        request_provider = param_obj.get("provider", "no-provider-from-backend")
        final_url = f'{param_obj.get("frontend-redirect", not_found_page)}?token={request_token}&provider={request_provider}'

        return RedirectResponse(url=final_url)
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(500, str(e))

    res = {
        "status": 200,
        "message": "The request has been successfully processed",
        "data": {"message": "success_response"},
    }
    return res


async def put_profiles_id(
    request: Request,
    db: Session,
    raw_data: schemas.PutProfilesId,
):
    id: str = raw_data.id
    user_id: Union[int, float] = raw_data.user_id
    display_name: str = raw_data.display_name
    avatar_url: str = raw_data.avatar_url
    bio: str = raw_data.bio
    phone_number: str = raw_data.phone_number
    birth_date_dt: str = convert_to_datetime(raw_data.birth_date_dt)
    updated_at_dt: str = convert_to_datetime(raw_data.updated_at_dt)

    query = db.query(models.Profiles)
    query = query.filter(and_(models.Profiles.id == id))
    profiles_edited_record = query.first()

    if profiles_edited_record:
        for key, value in {
            "id": id,
            "bio": bio,
            "user_id": user_id,
            "avatar_url": avatar_url,
            "display_name": display_name,
            "phone_number": phone_number,
            "birth_date_dt": birth_date_dt,
            "updated_at_dt": updated_at_dt,
        }.items():
            setattr(profiles_edited_record, key, value)

        db.commit()

        db.refresh(profiles_edited_record)

        profiles_edited_record = (
            profiles_edited_record.to_dict()
            if hasattr(profiles_edited_record, "to_dict")
            else vars(profiles_edited_record)
        )

    res = {
        "status": 200,
        "message": "This is the default message.",
        "data": {"profiles_edited_record": profiles_edited_record},
    }
    return res


async def delete_profiles_id(
    request: Request,
    db: Session,
    id: Union[int, float],
):

    query = db.query(models.Profiles)
    query = query.filter(and_(models.Profiles.id == id))

    record_to_delete = query.first()
    if record_to_delete:
        db.delete(record_to_delete)
        db.commit()
        profiles_deleted = record_to_delete.to_dict()
    else:
        profiles_deleted = record_to_delete

    res = {
        "status": 200,
        "message": "This is the default message.",
        "data": {"profiles_deleted": profiles_deleted},
    }
    return res


async def get_platform_auth_package_mayson_sso_auth_me(
    request: Request,
    db: Session,
):

    # get auth header

    try:
        auth_header = request.headers.get("authorization")
        auth_header = (
            auth_header[7:]
            if auth_header and auth_header.lower().startswith("bearer ")
            else auth_header
        )
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(500, str(e))

    import jwt

    try:
        user_profile = jwt.decode(
            auth_header,
            """trmu8_-7BNimFAhrk8OwGvS-07azAoNu3rLwmoyNWzo=""",
            algorithms=["HS256"],
        )
    except jwt.ExpiredSignatureError:
        raise HTTPException(status_code=401, detail="Token has expired.")
    except jwt.InvalidTokenError:
        raise HTTPException(status_code=401, detail="Invalid token.")

    # profile_data = user_profile["data"]

    try:
        profile_data = user_profile["data"]
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(500, str(e))

    res = {
        "status": 200,
        "message": "The request has been successfully processed",
        "data": {"user_profile": profile_data},
    }
    return res


async def get_platform_auth_package_mayson_sso_auth_login_google(
    request: Request,
    db: Session,
):

    # define client

    try:
        import httpx

        async def google_login():
            async with httpx.AsyncClient() as client:
                headers = {
                    "Authorization": "Bearer v4.public.eyJlbWFpbF9pZCI6ICJ0ZWxlZ2VtYWlsNjZAZ21haWwuY29tIiwgInVzZXJfaWQiOiAiZTM5NGVhNDFhNTFhNGZiY2IzMTE0MzllNGZiNTkxNGEiLCAib3JnX2lkIjogIk5BIiwgInN0YXRlIjogInNpZ251cCIsICJyb2xlX25hbWUiOiAiTkEiLCAicm9sZV9pZCI6ICJOQSIsICJwbGFuX2lkIjogIjExMiIsICJhY2NvdW50X3ZlcmlmaWVkIjogIjEiLCAiYWNjb3VudF9zdGF0dXMiOiAiMCIsICJ1c2VyX25hbWUiOiAiVGVsZUdlbWFpbCAyIiwgInNpZ251cF9xdWVzdGlvbiI6IDMsICJ0b2tlbl9saW1pdCI6IG51bGwsICJ0b2tlbl90eXBlIjogImFjY2VzcyIsICJleHAiOiAxNzg2NDQ5Njk2LCAiZXhwaXJ5X3RpbWUiOiAxNzg2NDQ5Njk2fSZRSJXZeP0kLZDBDSuFZdDm3xpbDlq2qedfP8S-gyci4squDAd7RoWVz5TjzZoDKuY_iHzCQf4pFBXaDNS6mgk",
                    "Content-Type": "application/json",
                }

                res = await client.get(
                    "https://cc1fbde45ead-in-south-01.mayson.dev/sigma/api/v1/sso/auth/google/login?collection_id=coll_3a3d3ee816574ee89e0df4d7bc383de9",
                    headers=headers,
                )

            res.raise_for_status()

            try:
                response_obj = dict(res.json())
                final_url = response_obj.get("value")
                return final_url
            except Exception as e:
                return f"https://mayson.dev/not-found?reason={str(e)}"

        return RedirectResponse(url=await google_login())
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(500, str(e))

    res = {
        "status": 200,
        "message": "The request has been successfully processed",
        "data": {"message": "success_response"},
    }
    return res


async def post_platform_auth_package_mayson_auth_user_register(
    request: Request,
    db: Session,
    raw_data: schemas.PostPlatformAuthPackageMaysonAuthUserRegister,
):
    email: str = raw_data.email
    password: str = raw_data.password

    query = db.query(models.Users)
    query = query.filter(and_(models.Users.email == email))

    existing_record = query.first()

    existing_record = (
        (
            existing_record.to_dict()
            if hasattr(existing_record, "to_dict")
            else vars(existing_record)
        )
        if existing_record
        else existing_record
    )

    if existing_record:

        raise HTTPException(status_code=400, detail="User already exists.")
    else:
        pass

    from passlib.hash import md5_crypt

    encrypt_pass = md5_crypt.hash(password)

    record_to_be_added = {"email": email, "password": encrypt_pass}
    new_users = models.Users(**record_to_be_added)
    db.add(new_users)
    db.commit()
    db.refresh(new_users)
    post_user_record = new_users.to_dict()

    res = {"status": 200, "message": "User registered successfully", "data": {}}
    return res
