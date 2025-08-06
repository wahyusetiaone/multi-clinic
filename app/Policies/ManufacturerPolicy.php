<?php

namespace App\Policies;

use App\Models\User;
use App\Models\Manufacturer;
use Illuminate\Auth\Access\HandlesAuthorization;

class ManufacturerPolicy
{
    use HandlesAuthorization;

    public function viewAny(User $user): bool
    {
        if ($user->hasRole('super_owner')) {
            return true;
        }
        return $user->hasAnyRole(['organization_owner', 'admin_clinic', 'receptionist']);
    }

    public function view(User $user, Manufacturer $manufacturer): bool
    {
        if ($user->hasRole('super_owner')) {
            return true;
        }
        if ($user->hasRole('organization_owner')) {
            return $user->ownedOrganization && $user->ownedOrganization->id === $manufacturer->organization_id;
        }
        if ($user->hasAnyRole(['admin_clinic', 'receptionist'])) {
            if ($user->employee && $user->employee->organization_id === $manufacturer->organization_id) {
                return true;
            }
        }
        return false;
    }

    public function create(User $user): bool
    {
        return $user->hasAnyRole(['super_owner', 'organization_owner', 'admin_clinic']);
    }

    public function update(User $user, Manufacturer $manufacturer): bool
    {
        if ($user->hasRole('super_owner')) {
            return true;
        }
        if ($user->hasRole('organization_owner')) {
            return $user->ownedOrganization && $user->ownedOrganization->id === $manufacturer->organization_id;
        }
        if ($user->hasRole('admin_clinic')) {
            if ($user->employee && $user->employee->organization_id === $manufacturer->organization_id) {
                return true;
            }
        }
        return false;
    }

    public function delete(User $user, Manufacturer $manufacturer): bool
    {
        if ($user->hasRole('super_owner')) {
            return true;
        }
        if ($user->hasRole('organization_owner')) {
            return $user->ownedOrganization && $user->ownedOrganization->id === $manufacturer->organization_id;
        }
        if ($user->hasRole('admin_clinic')) {
            if ($user->employee && $user->employee->organization_id === $manufacturer->organization_id) {
                return true;
            }
        }
        return false;
    }

    public function restore(User $user, Manufacturer $manufacturer): bool
    {
        if ($user->hasRole('super_owner')) {
            return true;
        }
        return $user->hasAnyRole(['organization_owner', 'admin_clinic']) && $user->ownedOrganization && $user->ownedOrganization->id === $manufacturer->organization_id;
    }

    public function forceDelete(User $user, Manufacturer $manufacturer): bool
    {
        if ($user->hasRole('super_owner')) {
            return true;
        }
        return $user->hasAnyRole(['organization_owner', 'admin_clinic']) && $user->ownedOrganization && $user->ownedOrganization->id === $manufacturer->organization_id;
    }
}

