#include <openfhe.h>
#include <iostream>

using namespace lbcrypto;

#define DEBUG 1

void customCircuit2(){

    CCParams<CryptoContextCKKSRNS> params;

    params.SetMultiplicativeDepth(7); 
    params.SetScalingModSize(59); 
    params.SetFirstModSize(60); 
    params.SetRingDim(32768); 
    params.SetBatchSize(4);
    params.SetSecurityLevel(SecurityLevel::HEStd_128_classic); 
    params.SetScalingTechnique(FIXEDAUTO); 


    // generate crypto context
    auto cc = GenCryptoContext(params);
    
    // enabling crypto cababilities of the cryptoContext 
    cc->Enable(PKE); 
    cc->Enable(KEYSWITCH); 
    cc->Enable(LEVELEDSHE);
    cc->Enable(ADVANCEDSHE); // needed for rotations 

    // 3. Key Generation
    KeyPair<DCRTPoly> keys = cc->KeyGen();

    // 4. creates a relinearization key to return the multiplication result to a ciphertext of size 2
    cc->EvalMultKeyGen(keys.secretKey);

    // generates rotation key that allo roation by 1 and 2 slots
    // second parameter is an indexList (list of rotation indices) --> list of rotations supp
    cc->EvalRotateKeyGen(keys.secretKey, {1}); 

    std::cout << "CryptoContext generated successfully!" << std::endl;

    std::vector<double> inputVector = {1, 2, 3, 4};
    Plaintext plainInputVector = cc->MakeCKKSPackedPlaintext(inputVector);


    // Encryption c= EncP(pk, m)
    Ciphertext<DCRTPoly> encInputVector = cc->Encrypt(keys.publicKey, plainInputVector);


    // 1. Rotate Vectors 
    Ciphertext<DCRTPoly> firstVec = cc->EvalRotate(encInputVector, 1); 
    Ciphertext<DCRTPoly> secondVec = cc->EvalRotate(firstVec, 1);
    Ciphertext<DCRTPoly> thirdVec = cc->EvalRotate(secondVec, 1);

    // 2. accumulate addition in first value 
    Ciphertext<DCRTPoly> acc1 = cc->EvalAdd(encInputVector, firstVec);
    Ciphertext<DCRTPoly> acc2 = cc->EvalAdd(acc1, secondVec);
    Ciphertext<DCRTPoly> finalResult = cc->EvalAdd(acc2, thirdVec); 

    // 3. Extract first value only by multiplying with [1,0,0,0]
    std::vector<double> selectorVector = {1, 0, 0, 0};
    Plaintext plainSelectorVector = cc->MakeCKKSPackedPlaintext(selectorVector);
    Ciphertext<DCRTPoly> finalResultSelected = cc->EvalMult(finalResult, plainSelectorVector);


    
    // Decrypt the final result
    Plaintext plainResult;
    cc->Decrypt(keys.secretKey, finalResultSelected, &plainResult);
    plainResult->SetLength(1);
    std::cout << "\nDecrypted f(x): " << plainResult << std::endl;

}

int main() {

    customCircuit2();

    return 0; 
} 