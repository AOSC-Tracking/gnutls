import subprocess
import json
import argparse

ECDH_WYCHEPROOF_TEST = {
    0 : "AdditionChain",
    1 : "CVE_2017_8932",
    2 : "CompressedPoint",
    3 : "CompressedPublic",
    4 : "EdgeCaseDoubling",
    5 : "EdgeCaseEphemeralKey",
    6 : "EdgeCaseSharedSecret",
    7 : "InvalidAsn",
    8 : "InvalidCompressedPublic",
    9 : "InvalidCurveAttack",
    10 : "InvalidEncoding",
    11 : "InvalidPublic",
    12 : "LargeCofactor",
    13 : "Modified_curve_parameter",
    14 : "ModifiedCofactor",
    15 : "ModifiedGenerator",
    16 : "ModifiedGroup",
    17 : "ModifiedPrime",
    18 : "ModifiedPublicPoint",
    19 : "NegativeCofactor",
    20 : "Normal",
    21 : "UnnamedCurve",
    22 : "UnusedParam",
    23 : "WeakPublicKey",
    24 : "WrongCurve",
    25 : "WrongOrder"
}
parser = argparse.ArgumentParser(description="Read test JSON file")
parser.add_argument('JsonFile', metavar='JsonFile', type=str, help='the path to the JSON file')
parser.add_argument('ExeFile', metavar='ExeFile', type=str, help='the path to the test EXE file')

args = parser.parse_args()

with open(args.JsonFile, 'r') as f:
    data = json.load(f)

testGroup = data["testGroups"][0]
testType = testGroup["type"]

print("Test type: " + testType)

if "Ecdh" in testType:
    testCurve = testGroup["curve"]
    print("Test curve: " + testCurve)
    testEncoding = testGroup["encoding"]
    for test in testGroup["tests"]:
        testID = test["tcId"]
        print("Test ID: " + str(testID))
        testResult = test["comment"]
        print("Test bug type: " + testResult) 
        # Testing
        test["public"] = "04410462d5bd3372af75fe85a040715d0f502428e07046868b0bfdfa61d731afe44f26ac333a93a9e70a81cd5a95b5bf8d13990eb741c8c38872b4a07d275a014e30cf"
        result = subprocess.run([args.ExeFile,test["public"],test["private"],test["shared"], "0"], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        return_code = result.returncode
        stdout_output = result.stdout.strip(b"\n").decode()
        stderr_output = result.stderr.decode()
        # Temporary output handling
        if stdout_output != "" :
            print(stdout_output)
        elif stderr_output != "":
            print(stderr_output)
        if int(return_code) == 255:
            print("Fail")
        if int(return_code) == 27:
            print("Normal test")
        if ECDH_WYCHEPROOF_TEST[int(return_code)] == test["flags"][0]:
            print("Test valid")
        break
