// SPDX-FileCopyrightText: Estonian Information System Authority
// SPDX-License-Identifier: LGPL-2.1-or-later

#define CRYPTOKI_EXPORTS
#include "../src/crypto/pkcs11.h"

CK_RV C_GetFunctionList(CK_FUNCTION_LIST_PTR_PTR functions)
{
    static bool initialized = false;
    static CK_FUNCTION_LIST module {
        .C_Initialize = [](void *) {
            if(initialized)
                return CKR_CRYPTOKI_ALREADY_INITIALIZED;
            initialized = true;
            return CKR_OK;
        },
        .C_Finalize = [](void *) {
            initialized = false;
            return CKR_OK;
        }
    };
    *functions = &module;
    return CKR_OK;
}
