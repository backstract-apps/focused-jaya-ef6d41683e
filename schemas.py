from pydantic import BaseModel,Field,field_validator

import datetime

import uuid

from typing import Any, Dict, List,Optional,Tuple,Union

import re

class AuditLogs(BaseModel):
    user_id: Optional[Union[int, float]]=None
    event_type: str
    ip_address: Optional[str]=None
    user_agent: Optional[str]=None
    metadata: Optional[str]=None
    created_at_dt: Optional[Any]=None


class ReadAuditLogs(BaseModel):
    user_id: Optional[Union[int, float]]=None
    event_type: str
    ip_address: Optional[str]=None
    user_agent: Optional[str]=None
    metadata: Optional[str]=None
    created_at_dt: Optional[Any]=None
    class Config:
        from_attributes = True


class AuthUserRoles(BaseModel):
    user_id: Optional[Union[int, float]]=None
    role: Optional[str]=None
    is_verified: Optional[Union[int, float]]=None
    is_active: Optional[Union[int, float]]=None
    created_at_dt: Optional[Any]=None
    updated_at_dt: Optional[Any]=None


class ReadAuthUserRoles(BaseModel):
    user_id: Optional[Union[int, float]]=None
    role: Optional[str]=None
    is_verified: Optional[Union[int, float]]=None
    is_active: Optional[Union[int, float]]=None
    created_at_dt: Optional[Any]=None
    updated_at_dt: Optional[Any]=None
    class Config:
        from_attributes = True


class Profiles(BaseModel):
    user_id: Optional[Union[int, float]]=None
    display_name: str
    avatar_url: Optional[str]=None
    bio: Optional[str]=None
    phone_number: Optional[str]=None
    birth_date_dt: Optional[Any]=None
    updated_at_dt: Optional[Any]=None


class ReadProfiles(BaseModel):
    user_id: Optional[Union[int, float]]=None
    display_name: str
    avatar_url: Optional[str]=None
    bio: Optional[str]=None
    phone_number: Optional[str]=None
    birth_date_dt: Optional[Any]=None
    updated_at_dt: Optional[Any]=None
    class Config:
        from_attributes = True


class RefreshTokens(BaseModel):
    user_id: Optional[Union[int, float]]=None
    token_hash: str
    expires_at_dt: Any
    revoked: Optional[Union[int, float]]=None
    created_at_dt: Optional[Any]=None


class ReadRefreshTokens(BaseModel):
    user_id: Optional[Union[int, float]]=None
    token_hash: str
    expires_at_dt: Any
    revoked: Optional[Union[int, float]]=None
    created_at_dt: Optional[Any]=None
    class Config:
        from_attributes = True


class Users(BaseModel):
    email: str
    password: str
    created_at_dt: Optional[Any]=None


class ReadUsers(BaseModel):
    email: str
    password: str
    created_at_dt: Optional[Any]=None
    class Config:
        from_attributes = True




class PostRefreshTokens(BaseModel):
    user_id: Optional[Union[int, float]]=None
    token_hash: str = Field(..., max_length=255)
    expires_at_dt: str = Field(..., max_length=100)
    revoked: Optional[Union[int, float]]=None
    created_at_dt: Optional[str]=None

    class Config:
        from_attributes = True



class PutRefreshTokensId(BaseModel):
    id: str = Field(..., max_length=100)
    user_id: Optional[Union[int, float]]=None
    token_hash: str = Field(..., max_length=255)
    expires_at_dt: str = Field(..., max_length=100)
    revoked: Optional[Union[int, float]]=None
    created_at_dt: Optional[str]=None

    class Config:
        from_attributes = True



class PostUsers(BaseModel):
    email: str = Field(..., max_length=255)
    password: str = Field(..., max_length=255)
    created_at_dt: Optional[str]=None

    class Config:
        from_attributes = True



class PutUsersId(BaseModel):
    id: str = Field(..., max_length=100)
    email: str = Field(..., max_length=255)
    password: str = Field(..., max_length=255)
    created_at_dt: Optional[str]=None

    class Config:
        from_attributes = True



class PostAuthUserRoles(BaseModel):
    user_id: Optional[Union[int, float]]=None
    role: Optional[str]=None
    is_verified: Optional[Union[int, float]]=None
    is_active: Optional[Union[int, float]]=None
    created_at_dt: Optional[str]=None
    updated_at_dt: Optional[str]=None

    class Config:
        from_attributes = True



class PostProfiles(BaseModel):
    user_id: Optional[Union[int, float]]=None
    display_name: str = Field(..., max_length=100)
    avatar_url: Optional[str]=None
    bio: Optional[str]=None
    phone_number: Optional[str]=None
    birth_date_dt: Optional[str]=None
    updated_at_dt: Optional[str]=None

    class Config:
        from_attributes = True



class PostAuditLogs(BaseModel):
    user_id: Optional[Union[int, float]]=None
    event_type: str = Field(..., max_length=50)
    ip_address: Optional[str]=None
    user_agent: Optional[str]=None
    metadata: Optional[str]=None
    created_at_dt: Optional[str]=None

    class Config:
        from_attributes = True



class PutAuditLogsId(BaseModel):
    id: str = Field(..., max_length=100)
    user_id: Optional[Union[int, float]]=None
    event_type: str = Field(..., max_length=50)
    ip_address: Optional[str]=None
    user_agent: Optional[str]=None
    metadata: Optional[str]=None
    created_at_dt: Optional[str]=None

    class Config:
        from_attributes = True



class PostPlatformAuthPackageMaysonAuthUserLogin(BaseModel):
    email: str = Field(..., max_length=100)
    password: str = Field(..., max_length=100)

    class Config:
        from_attributes = True



class PutAuthUserRolesId(BaseModel):
    id: str = Field(..., max_length=100)
    user_id: Optional[Union[int, float]]=None
    role: Optional[str]=None
    is_verified: Optional[Union[int, float]]=None
    is_active: Optional[Union[int, float]]=None
    created_at_dt: Optional[str]=None
    updated_at_dt: Optional[str]=None

    class Config:
        from_attributes = True



class PutProfilesId(BaseModel):
    id: str = Field(..., max_length=100)
    user_id: Optional[int]=None
    display_name: str = Field(..., max_length=100)
    avatar_url: Optional[str]=None
    bio: Optional[str]=None
    phone_number: Optional[str]=None
    birth_date_dt: Optional[str]=None
    updated_at_dt: Optional[str]=None

    class Config:
        from_attributes = True



class PostPlatformAuthPackageMaysonAuthUserRegister(BaseModel):
    email: str = Field(..., max_length=100)
    password: str = Field(..., max_length=100)

    class Config:
        from_attributes = True



# Query Parameter Validation Schemas

class GetRefreshTokensIdQueryParams(BaseModel):
    """Query parameter validation for get_refresh_tokens_id"""
    id: int = Field(..., ge=1, description="Id")

    class Config:
        populate_by_name = True


class DeleteRefreshTokensIdQueryParams(BaseModel):
    """Query parameter validation for delete_refresh_tokens_id"""
    id: int = Field(..., ge=1, description="Id")

    class Config:
        populate_by_name = True


class GetUsersIdQueryParams(BaseModel):
    """Query parameter validation for get_users_id"""
    id: int = Field(..., ge=1, description="Id")

    class Config:
        populate_by_name = True


class DeleteUsersIdQueryParams(BaseModel):
    """Query parameter validation for delete_users_id"""
    id: int = Field(..., ge=1, description="Id")

    class Config:
        populate_by_name = True


class GetProfilesIdQueryParams(BaseModel):
    """Query parameter validation for get_profiles_id"""
    id: int = Field(..., ge=1, description="Id")

    class Config:
        populate_by_name = True


class GetAuditLogsIdQueryParams(BaseModel):
    """Query parameter validation for get_audit_logs_id"""
    id: int = Field(..., ge=1, description="Id")

    class Config:
        populate_by_name = True


class GetAuthUserRolesIdQueryParams(BaseModel):
    """Query parameter validation for get_auth_user_roles_id"""
    id: int = Field(..., ge=1, description="Id")

    class Config:
        populate_by_name = True


class DeleteAuditLogsIdQueryParams(BaseModel):
    """Query parameter validation for delete_audit_logs_id"""
    id: int = Field(..., ge=1, description="Id")

    class Config:
        populate_by_name = True


class DeleteAuthUserRolesIdQueryParams(BaseModel):
    """Query parameter validation for delete_auth_user_roles_id"""
    id: int = Field(..., ge=1, description="Id")

    class Config:
        populate_by_name = True


class DeleteProfilesIdQueryParams(BaseModel):
    """Query parameter validation for delete_profiles_id"""
    id: int = Field(..., ge=1, description="Id")

    class Config:
        populate_by_name = True
