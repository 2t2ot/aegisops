# Real-repo selection — FIXED BEFORE ANY ANALYSIS

Fixed: 2026-12-12 (Africa/Cairo), before cloning/running static analysis on any listed repo.
Discovery: `gh search repos` (JavaScript) with queries:
`express jwt authentication api stars:30..1000`, `express mongoose jwt rest api stars:30..1000`,
`nodejs express authentication crud stars:30..1000`, `express passport authentication app stars:30..1000`,
plus object-app scouting queries (notes/todo/blog/task) used only to define the CRUD stratum.

## Criteria (applied in encounter order within each stratum)
- Public, non-fork, non-archived, primary language JavaScript.
- 30–1000 stars (modest: real users, not a flagship framework), repo size ≤ ~4 MB.
- Description indicates Express + authentication (JWT/passport) and user routes or user-owned-object CRUD.
- Excluded: libraries/middleware (not apps), GraphQL-only, SSO-only, external-service-only auth
  (e.g. Cognito/Twilio), examples with no user/object routes.
- Stratified 5 + 5 (declared upfront): auth-API boilerplates + CRUD/object apps, so the sample
  contains both user-record endpoints and user-owned-object endpoints.
- No substitution after seeing results. A repo that fails to clone/boot/authenticate stays in
  the table as a loss with its exact reason.

## The fixed list of 10
| # | Repo | Stars* | Size KB* | Stratum | Why it qualifies |
|---|---|---|---|---|---|
| 1 | aichbauer/express-rest-api-boilerplate | 496 | 164 | auth-API | Express REST + JWT, sqlite/mysql/postgres support, user routes |
| 2 | trulymittal/API-Authentication-NodeJs | 227 | 322 | auth-API | Express + MongoDB/Redis JWT auth API |
| 3 | adnanrahic/securing-restful-apis-with-jwt | 335 | 40 | auth-API | Securing a RESTful CRUD API with JWT (Express) |
| 4 | dipakkr/node-auth | 88 | 74 | auth-API | Express + JWT authentication implementation |
| 5 | MarkKhramko/nodejs-express-jwt | 64 | 748 | auth-API | Express REST boilerplate, JWT, MySQL/PostgreSQL |
| 6 | davellanedam/node-express-mongodb-jwt-rest-api-skeleton | 908 | 1984 | CRUD/object | Node/Express/MongoDB JWT REST skeleton with user/item resources |
| 7 | CROSP/blog-api-nodejs-example | 49 | 3530 | CRUD/object | Secure blog REST API, Express + JWT + Mongoose (posts/users) |
| 8 | fazt/mern-crud-auth | 98 | 244 | CRUD/object | MERN CRUD app with authentication (tasks/users) |
| 9 | TonyMckes/conduit-realworld-example-app | 126 | 2660 | CRUD/object | RealWorld full-stack app (articles/users/profiles), Express backend |
| 10 | fsojitra/Registration-Login-and-CRUD-Action-using-MERN-stack | 161 | 3738 | CRUD/object | Registration/login + CRUD, Express/MongoDB/JWT |

*Stars/size as returned by `gh search repos` at selection time.
