/*
 * SLH-DSA Strong Type Definitions
 * (C) 2023 Jack Lloyd
 *     2023 Fabian Albert, René Meusel, Amos Treiber - Rohde & Schwarz Cybersecurity
 *
 * Botan is released under the Simplified BSD License (see license.txt)
 **/

#ifndef BOTAN_SLH_DSA_TYPES_H_
#define BOTAN_SLH_DSA_TYPES_H_

#include <botan/secmem.h>
#include <botan/strong_type.h>

namespace Botan {

/*
 * The following gives an overview about the different building blocks of
 * SLH-DSA and how they are connected. In general, we always consider sequences of bytes
 * that are interpreted in the following manner (flattening the || operation, i.e.,
 * mapping the byte sequence of a strong type onto the underlying byte sequence of the containing strong type).
 * Only FORS indices are not seen as byte sequences.
 *
 * SLH-DSA secret key is built up like the following:
 * [SlhDsaSecretSeed || SlhDsaSecretPRF || SlhDsaPublicSeed || SlhDsaTreeNode] (the last chunk is the root node of SLH-DSA' topmost XMSS tree)
 *
 * SLH-DSA public key is built up like the following:
 * [SlhDsaPublicSeed || SlhDsaTreeNode] (the last chunk is the root node of SLH-DSA's topmost XMSS tree)]
 *
 * SLH-DSA signature is built up like the following:
 * [SlhDsaMessageRandomness (n bytes) || ForsSignature (k(a+1)*n = fors_signature_bytes bytes) || SlhDsaHypertreeSignature]. SlhDsaHypertreeSignature contains a total of
 * d SlhDsaXmssSignatures, with (h+d*len)*n = xmss_signature_bytes bytes each.
 *
 * ForsSignature is built up like the following:
 * [<Leaf Secret of FORS Subtree 1>(n bytes) || SlhDsaAuthenticationPath (Subtree 1, a*n bytes) || ... || <Leaf Secret of FORS Subtree k>(n bytes) || SlhDsaAuthenticationPath (Subtree k, a*n bytes)]
 * We define no special type for the leaf secret. The leaf secret is the secret PRF output that is hashed to create a FORS subtree's leaf.
 *
 * SlhDsaXmssSignature is built up like the following:
 * [WotsSignature || SlhDsaAuthenticationPath]
 *
 * WotsSignature is built up like the following:
 * [WotsNode || ... || WotsNode] contains len WotsNodes, each of length n bytes.
 */

/// The prefix appended to the message in [hash_]slh_sign and slh_verify.
/// E.g. for SLH-DSA (pure): 0x00 || |ctx| || ctx. Empty for SPHINCS+.
using SlhDsaMessagePrefix = Strong<std::vector<uint8_t>, struct SlhDsaMessagePrefix_>;
// The input to [hash_]slh_sign and [hash_]slh_verify
using SlhDsaInputMessage = Strong<std::vector<uint8_t>, struct SlhDsaInputMessage_>;

/// M' representation of FIPS 205 (the input to slh_sign_internal and slh_verify_internal)
struct SlhDsaMessageInternal {
      SlhDsaMessagePrefix prefix;
      SlhDsaInputMessage message;
};

using SlhDsaContext = Strong<std::vector<uint8_t>, struct SlhDsaContext_>;

using SlhDsaHashedMessage = Strong<std::vector<uint8_t>, struct SlhDsaHashedMessage_>;
using SlhDsaPublicSeed = Strong<std::vector<uint8_t>, struct SlhDsaPublicSeed_>;
using SlhDsaSecretSeed = Strong<secure_vector<uint8_t>, struct SlhDsaSecretSeed_>;
using SlhDsaSecretPRF = Strong<secure_vector<uint8_t>, struct SlhDsaSecretPRF_>;
using SlhDsaOptionalRandomness = Strong<secure_vector<uint8_t>, struct SlhDsaOptionalRandomness_>;
using SlhDsaMessageRandomness = Strong<secure_vector<uint8_t>, struct SlhDsaMessageRandomness_>;
using SlhDsaXmssSignature = Strong<std::vector<uint8_t>, struct SlhDsaXmssSignature_>;
using SlhDsaHypertreeSignature = Strong<std::vector<uint8_t>, struct SlhDsaHypertreeSignature_>;
using SlhDsaAuthenticationPath = Strong<std::vector<uint8_t>, struct SlhDsaAuthenticationPath_>;

/// Either an XMSS or FORS tree node or leaf
using SlhDsaTreeNode = Strong<std::vector<uint8_t>, struct SlhDsaTreeNode_>;
using ForsLeafSecret = Strong<secure_vector<uint8_t>, struct ForsLeafSecret_>;
using ForsSignature = Strong<std::vector<uint8_t>, struct ForsSignature_>;
using WotsPublicKey = Strong<std::vector<uint8_t>, struct WotsPublicKey_>;

/// End node of a WOTS+ chain (part of the WOTS+ public key)
using WotsPublicKeyNode = Strong<std::vector<uint8_t>, struct WotsPublicKeyNode_>;

/// Start (or intermediate) node of a WOTS+ chain
using WotsNode = Strong<secure_vector<uint8_t>, struct WotsNode_>;
using WotsSignature = Strong<secure_vector<uint8_t>, struct WotsSignature_>;

/// Index of the layer within a FORS/XMSS tree
using TreeLayerIndex = Strong<uint32_t, struct TreeLayerIndex_, EnableArithmeticWithPlainNumber>;

/// Index of a layer in the XMSS hyper-tree
using HypertreeLayerIndex = Strong<uint32_t, struct HypertreeLayerIndex_>;

/// Index of an XMSS tree (unique for just the local hyper-tree layer)
using XmssTreeIndexInLayer = Strong<uint64_t, struct XmssTreeIndexInLayer_, EnableArithmeticWithPlainNumber>;

/// Index of an individual node inside an XMSS or FORS tree
using TreeNodeIndex = Strong<uint32_t, struct TreeNodeIndex_, EnableArithmeticWithPlainNumber>;

/// Index of a WOTS chain within a single usage of WOTS
using WotsChainIndex = Strong<uint32_t, struct WotsChainIndex_>;

/// Index of a hash application inside a single WOTS chain (integers in "base_w")
using WotsHashIndex = Strong<uint8_t, struct WotsHashIndex_, EnableArithmeticWithPlainNumber>;

}  // namespace Botan

#endif
