// All credentials are synthetic and non-functional.

export const demoFiles = [
    {
        name: "sample_code.py",
        content: `
api_key = ${JSON.stringify("demo key")}
password = ${JSON.stringify("demo password")}
github_token = ${JSON.stringify("demo GitHub credential")}
username = "harini"
app_name = "SecretShield"
print("Application started")
`.trim()
    },
    {
        name: "sample_config.js",
        content: `
const apiKey = ${JSON.stringify("demo API credential")};
const access_token = ${JSON.stringify("demo access credential")};
const client_secret = ${JSON.stringify("demo client credential")};
const database_password = ${JSON.stringify("demo database credential")};
const appName = "SecretShield";
const port = 3000;
const secureKey = process.env.API_KEY;
`.trim()
    },
    {
        name: "sample_entropy.py",
        content: `
message = ${JSON.stringify("Ab3D" + "e5Gh" + "7Jk9" + "Mn2P")}
identifier = ${JSON.stringify("Qr4S" + "t6Uv" + "8Wx1" + "Yz3B")}
`.trim()
    }
];
