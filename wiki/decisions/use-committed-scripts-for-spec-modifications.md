# Decision: Use committed scripts for spec modifications

## The problem to solve
This repo should satisfy 2 requirements:
1. The schema of the resources should be OpenAPI spec driven. Meaning- it is generated out of the OpenAPI spec.
2. The generated schema of the resources needs some adjustments and overrides.
Editting the generated schema manually is not a good idea, since the changes will be wiped by the next schema generation.

## The decision
Instead of manually editting the generated schema, use scripts which execute the same modifications to the generated schema every time
Commit those scripts to the repo. 